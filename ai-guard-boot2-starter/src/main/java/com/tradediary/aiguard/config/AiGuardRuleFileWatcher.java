package com.tradediary.aiguard.config;

import com.tradediary.aiguard.core.ComplianceAuditor;
import com.tradediary.aiguard.core.InductionAuditor;
import com.tradediary.aiguard.core.InputDetector;
import com.tradediary.aiguard.core.OutputAuditor;
import com.tradediary.aiguard.core.RulesReloader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * rules-file 热加载轮询器：定时比对文件 lastModified，变化时用 RulesReloader 全量重建规则。
 * 不用 WatchService（NFS/容器挂载/inotify 限制/编辑器原子 rename 都有坑），mtime 轮询最鲁棒且成本可忽略。
 * 不满足条件（rules-file 为空 / 非文件路径 / classpath 等资源 / rules-watch=false）时内部 disabled，
 * 不建线程，shutdown 空转。首轮只记基线 mtime（启动时已 apply 过一次，不重复加载）。
 * <p>
 * 可选的 HMAC-SHA256 签名校验：配置 ai.guard.rules-signing-key（base64）后，
 * reload 前会读同目录同名 .sig 文件校验 HMAC，签名不匹配拒绝 reload 并告警。
 */
public class AiGuardRuleFileWatcher {

  private static final Logger log = LoggerFactory.getLogger(AiGuardRuleFileWatcher.class);

  private final boolean disabled;
  private final File file;               // disabled 时为 null
  private final RulesReloader reloader;  // disabled 时为 null
  private final ScheduledExecutorService executor; // disabled 时为 null
  private final byte[] signingKey;       // null 表示不校验签名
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
      this.signingKey = null;
      return;
    }
    this.disabled = false;
    this.file = f;
    this.reloader = new RulesReloader(props, inputDetector, outputAuditor,
        complianceAuditor, inductionAuditor);
    String sk = props.getRulesSigningKey();
    byte[] keyBytes = null;
    if (sk != null && !sk.trim().isEmpty()) {
      try {
        keyBytes = Base64.getDecoder().decode(sk.trim());
        log.info("[ai-guard] 规则文件签名校验已启用: signing-key (base64, len={})", keyBytes.length);
      } catch (IllegalArgumentException e) {
        log.warn("[ai-guard] rules-signing-key 不是合法的 base64，签名校验已禁用: {}", e.getMessage());
      }
    }
    this.signingKey = keyBytes;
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
    try {
      byte[] raw = readAll(file);
      if (signingKey != null) {
        if (!verifySignature(raw)) {
          log.warn("[ai-guard] 规则文件手动重载拒绝：签名校验失败");
          return false;
        }
      }
      return doReload(raw);
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件手动重载失败: {}", e.toString());
      return false;
    }
  }

  /** 执行重载（已做签名校验）。 */
  private boolean doReload(byte[] raw) {
    try (InputStream in = new java.io.ByteArrayInputStream(raw)) {
      boolean ok = reloader.reload(in);
      if (ok) lastModified = file.lastModified();
      return ok;
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件 reload 失败: {}", e.toString());
      return false;
    }
  }

  /**
   * 签名校验：对文件内容做 HMAC-SHA256，与同目录同名 .sig 文件比对（base64）。
   * 签名文件缺失视为校验失败（签名模式下 .sig 文件必须存在）。
   */
  private boolean verifySignature(byte[] raw) {
    File sigFile = new File(file.getParentFile(), file.getName() + ".sig");
    if (!sigFile.isFile()) {
      log.warn("[ai-guard] 签名校验失败：缺少 .sig 文件 {}", sigFile.getAbsolutePath());
      return false;
    }
    try {
      byte[] expectedRaw = Files.readAllBytes(sigFile.toPath());
      String expected = new String(expectedRaw).trim();
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
      String actual = Base64.getEncoder().encodeToString(mac.doFinal(raw));
      boolean ok = actual.equals(expected);
      if (!ok) {
        log.warn("[ai-guard] 签名校验失败：HMAC-SHA256 不匹配，拒绝 reload");
      }
      return ok;
    } catch (Exception e) {
      log.warn("[ai-guard] 签名校验异常: {}", e.toString());
      return false;
    }
  }

  private void poll() {
    try {
      long lm = file.lastModified();
      if (lm == lastModified) return;
      byte[] raw = readAll(file);
      if (signingKey != null && !verifySignature(raw)) {
        // 签名不匹配不更新 mtime：等下次文件（及其 .sig）都被改对了再 reload
        return;
      }
      doReload(raw);
      // 失败不更新 mtime：下一轮自动重试（可能读到编辑器写到一半的内容）
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件轮询异常: {}", e.toString());
    }
  }

  /** Java 8 兼容：readAllBytes 替代（读整个文件到内存；规则 YAML 通常 < 1MB）。 */
  private static byte[] readAll(File f) throws java.io.IOException {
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
