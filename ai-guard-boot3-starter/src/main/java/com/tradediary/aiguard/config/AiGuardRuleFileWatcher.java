package com.tradediary.aiguard.config;

import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.RulesReloader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * rules-file 热加载轮询器：定时比对文件 lastModified，变化时用 RulesReloader 全量重建规则。
 * 不用 WatchService（NFS/容器挂载/inotify 限制/编辑器原子 rename 都有坑），mtime 轮询最鲁棒且成本可忽略。
 * 不满足条件（rules-file 为空 / 非文件路径 / classpath 等资源 / rules-watch=false）时内部 disabled，
 * 不建线程，shutdown 空转。首轮只记基线 mtime（启动时已 apply 过一次，不重复加载）。
 */
public class AiGuardRuleFileWatcher {

  private static final Logger log = LoggerFactory.getLogger(AiGuardRuleFileWatcher.class);

  private final boolean disabled;
  private final File file;               // disabled 时为 null
  private final RulesReloader reloader;  // disabled 时为 null
  private final ScheduledExecutorService executor; // disabled 时为 null
  private volatile long lastModified;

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
    File f = resolveFile(props.getRulesFile());
    if (f == null || !f.isFile() || !props.isRulesWatch()) {
      this.disabled = true;
      this.file = null;
      this.reloader = null;
      this.executor = null;
      return;
    }
    this.disabled = false;
    this.file = f;
    this.reloader = new RulesReloader(props, inputDetector, outputAuditor,
        complianceAuditor, inductionAuditor);
    this.lastModified = f.lastModified();
    Duration iv = props.getRulesWatchInterval();
    long ms = iv == null ? 5000L : Math.max(500L, iv.toMillis());
    this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
      Thread t = new Thread(r, "ai-guard-rule-watch");
      t.setDaemon(true);
      return t;
    });
    this.executor.scheduleWithFixedDelay(this::poll, ms, ms, TimeUnit.MILLISECONDS);
    log.info("[ai-guard] 规则文件热加载已启用: {}（轮询间隔 {} ms）", f.getAbsolutePath(), ms);
  }

  /** file: 协议或裸文件系统路径 → File；classpath:/jar:/http: 等不可变资源 → null（不启用 watcher）。 */
  static File resolveFile(String loc) {
    if (loc == null || loc.trim().isEmpty()) return null;
    String s = loc.trim();
    if (s.startsWith("classpath:") || s.startsWith("classpath*:") || s.startsWith("jar:")
        || s.startsWith("http:") || s.startsWith("https:")) {
      return null;
    }
    if (s.startsWith("file:")) {
      try {
        return new File(URI.create(s));
      } catch (IllegalArgumentException e) {
        return new File(s.substring("file:".length())); // 含反斜杠等非 URI 合法字符的路径
      }
    }
    return new File(s);
  }

  /** 手动触发一次重载（给将来管理端点/actuator 留门）。 */
  public boolean reloadNow() {
    if (disabled) return false;
    try (InputStream in = new FileInputStream(file)) {
      boolean ok = reloader.reload(in);
      if (ok) lastModified = file.lastModified();
      return ok;
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件手动重载失败: {}", e.toString());
      return false;
    }
  }

  private void poll() {
    try {
      long lm = file.lastModified();
      if (lm == lastModified) return;
      boolean ok;
      try (InputStream in = new FileInputStream(file)) {
        ok = reloader.reload(in);
      }
      if (ok) {
        lastModified = lm;
      }
      // 失败不更新 mtime：下一轮自动重试（可能读到编辑器写到一半的内容）
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件轮询异常: {}", e.toString());
    }
  }

  public void shutdown() {
    if (executor != null) {
      try {
        executor.shutdownNow();
      } catch (Exception ignore) {
        // 关闭异常吞掉
      }
    }
  }
}
