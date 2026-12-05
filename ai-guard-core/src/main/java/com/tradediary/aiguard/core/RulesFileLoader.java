package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 从 YAML 流加载规则并合并进 {@link AiGuardConfig}（rules-file 配置）。
 * 文件结构：
 * <pre>
 * input:
 *   disabled: [io-cn-1]
 *   custom:
 *     - id: biz-cn-1
 *       category: DATA_EXFIL
 *       pattern: "你的api.?key"
 *       score: 40
 *       description: 套取密钥
 * output:
 *   custom: [...]
 * </pre>
 * 幂等：按 id 去重（config 已有同 id 规则时文件条目跳过），可被多次调用。
 * 任何失败（解析错误/snakeyaml 不在 classpath）只告警，不影响启动。
 * 资源定位与打开由调用方负责（core 不依赖 Spring 的 ResourceLoader）。
 */
public final class RulesFileLoader {

  private static final Logger log = LoggerFactory.getLogger(RulesFileLoader.class);
  private static final Object LOCK = new Object();

  private RulesFileLoader() {}

  public static void apply(AiGuardConfig cfg, InputStream in) {
    if (cfg == null || in == null) return;
    if (!yamlAvailable()) {
      log.warn("[ai-guard] 未引入 snakeyaml，忽略规则文件");
      return;
    }
    try {
      applyStrict(cfg, in);
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件加载失败，忽略: {}", e.toString());
    }
  }

  /**
   * 与 apply 相同的合并逻辑，但任何失败（解析错误/格式非法/snakeyaml 缺失）直接抛出——
   * 供热加载（RulesReloader）判定"加载失败保留旧规则"；apply 的容错行为不变。
   */
  public static void applyStrict(AiGuardConfig cfg, InputStream in) throws Exception {
    if (cfg == null || in == null) return;
    if (!yamlAvailable()) throw new IllegalStateException("snakeyaml 不在 classpath，无法解析规则文件");
    synchronized (LOCK) {
      // SafeConstructor：默认构造器支持 !! 标签实例化任意类（反序列化攻击面），规则文件只需纯数据
      Object root = new org.yaml.snakeyaml.Yaml(
          new org.yaml.snakeyaml.constructor.SafeConstructor(new org.yaml.snakeyaml.LoaderOptions())).load(in);
      if (!(root instanceof Map)) {
        throw new IllegalArgumentException("规则文件格式非法（顶层须为映射）");
      }
      Map<?, ?> map = (Map<?, ?>) root;
      mergeSection(map.get("input"), cfg.getInput().getRules(), "input");
      mergeSection(map.get("output"), cfg.getOutput().getRules(), "output");
      if (cfg.getCompliance() != null) {
        mergeSection(map.get("compliance"), cfg.getCompliance().getRules(), "compliance");
      }
      if (cfg.getInduction() != null) {
        mergeSection(map.get("induction"), cfg.getInduction().getRules(), "induction");
      }
      log.info("[ai-guard] 已加载规则文件（input custom={} / output custom={} / compliance custom={} / induction custom={}）",
          cfg.getInput().getRules().getCustom().size(),
          cfg.getOutput().getRules().getCustom().size(),
          cfg.getCompliance() == null ? 0 : cfg.getCompliance().getRules().getCustom().size(),
          cfg.getInduction() == null ? 0 : cfg.getInduction().getRules().getCustom().size());
    }
  }

  /** snakeyaml 为 optional 依赖：缺失时优雅降级（不抛 NoClassDefFoundError）。 */
  private static boolean yamlAvailable() {
    try {
      Class.forName("org.yaml.snakeyaml.Yaml");
      return true;
    } catch (ClassNotFoundException | NoClassDefFoundError e) {
      return false;
    }
  }

  private static void mergeSection(Object section, AiGuardConfig.Rules target, String name) {
    if (!(section instanceof Map)) return;
    Map<?, ?> m = (Map<?, ?>) section;
    Object disabled = m.get("disabled");
    if (disabled instanceof List) {
      Set<String> have = new HashSet<>(target.getDisabled());
      for (Object o : (List<?>) disabled) {
        String id = String.valueOf(o);
        if (have.add(id)) target.getDisabled().add(id);
      }
    }
    Object custom = m.get("custom");
    if (custom instanceof List) {
      Set<String> ids = new HashSet<>();
      for (AiGuardConfig.CustomRule c : target.getCustom()) ids.add(c.getId());
      for (Object o : (List<?>) custom) {
        if (!(o instanceof Map)) continue;
        Map<?, ?> cm = (Map<?, ?>) o;
        AiGuardConfig.CustomRule rule = new AiGuardConfig.CustomRule();
        rule.setId(str(cm.get("id")));
        rule.setCategory(str(cm.get("category")));
        rule.setPattern(str(cm.get("pattern")));
        rule.setDescription(str(cm.get("description")));
        Object score = cm.get("score");
        rule.setScore(score instanceof Number ? ((Number) score).intValue() : 30);
        if (rule.getPattern() == null || rule.getPattern().trim().isEmpty()) {
          log.warn("[ai-guard] 忽略 {} 段无 pattern 的规则 id={}", name, rule.getId());
          continue;
        }
        if (rule.getId() != null && !rule.getId().trim().isEmpty() && !ids.add(rule.getId())) {
          log.warn("[ai-guard] 忽略重复规则 id={}（config 或文件前段已定义）", rule.getId());
          continue;
        }
        target.getCustom().add(rule);
      }
    }
  }

  private static String str(Object o) {
    return o == null ? null : String.valueOf(o);
  }
}
