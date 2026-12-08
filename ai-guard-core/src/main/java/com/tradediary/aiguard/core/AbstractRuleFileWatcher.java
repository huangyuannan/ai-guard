package com.tradediary.aiguard.core;

import com.tradediary.aiguard.AiGuardConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * rules-file 热加载轮询器基类：定时比对文件 lastModified，变化时用 RulesReloader 全量重建规则。
 * 不用 WatchService（NFS/容器挂载/inotify 限制/编辑器原子 rename 都有坑），mtime 轮询最鲁棒且成本可忽略。
 * <p>
 * 可选 HMAC-SHA256 签名校验：配置 rulesSigningKey（base64）后，reload 前会读同目录同名 .sig 文件
 * 校验签名，签名不匹配拒绝 reload 并告警。签名缺失也视为校验失败（签名模式下 .sig 文件必须存在）。
 * <p>
 * 不满足条件（rules-file 为空 / 非文件路径 / classpath 等资源 / rules-watch=false）时内部 disabled，
 * 不建线程，shutdown 空转。首轮只记基线 mtime（启动时已 apply 过一次，不重复加载）。
 * <p>
 * 子类必须在构造器里调用 {@link #setReloader(RulesReloader)}，因为基类构造器里还不知道子类的 detector/auditor 字段。
 * 这避免了经典 Java 陷阱：super() 里调子类非 final 方法时子类字段尚未赋值。
 */
public abstract class AbstractRuleFileWatcher {

  private static final Logger log = LoggerFactory.getLogger(AbstractRuleFileWatcher.class);

  protected final boolean disabled;
  protected final File file;
  protected RulesReloader reloader; // 延迟设置：子类构造器字段赋值完后再 setReloader
  protected final ScheduledExecutorService executor;
  protected final byte[] signingKey; // null = 不校验签名
  protected volatile long lastModified;
  /** 与 mtime 联合判变更：mtime 秒级粒度文件系统上，同秒二次修改只比 mtime 会漏 */
  protected volatile long lastSize;

  protected AbstractRuleFileWatcher(AiGuardConfig props) {
    File f = resolveFile(props.getRulesFile());
    if (f == null || !f.isFile() || !props.isRulesWatch()) {
      this.disabled = true;
      this.file = null;
      this.executor = null;
      this.signingKey = null;
      return;
    }
    this.disabled = false;
    this.file = f;
    // 解析签名密钥
    byte[] keyBytes = null;
    String sk = props.getRulesSigningKey();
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
    this.lastSize = f.length();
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

  /** 子类实现：创建 RulesReloader，注入各自的检测实例。
   *  调用时机：子类构造器字段赋值完后手动调 {@link #setReloader}。 */
  protected abstract RulesReloader newReloader(AiGuardConfig props);

  /** 子类构造器在字段赋值完后必须调这个。 */
  protected final void setReloader(RulesReloader r) {
    if (this.reloader != null) throw new IllegalStateException("RulesReloader 已设置，不能重复");
    this.reloader = r;
  }

  /**
   * 子类可覆盖的文件读取方法。默认实现用 Files.readAllBytes（Java 11+）；
   * boot2 starter 应覆盖为 Java 8 兼容实现。
   */
  protected byte[] readAll(File f) throws IOException {
    return Files.readAllBytes(f.toPath());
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
        return new File(s.substring("file:".length()));
      }
    }
    return new File(s);
  }

  /** 手动触发一次重载（给管理端点/actuator 留门）。 */
  public boolean reloadNow() {
    if (disabled || reloader == null) return false;
    try {
      // 先记 mtime/size 再读内容：读取期间文件又变时，基线仍是旧值，下轮 poll 能再发现（宁可多重载一次，不可漏）
      long lm = file.lastModified();
      long ls = file.length();
      byte[] raw = readAll(file);
      if (signingKey != null && !verifySignature(raw)) {
        log.warn("[ai-guard] 规则文件手动重载拒绝：签名校验失败");
        return false;
      }
      return doReload(raw, lm, ls);
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件手动重载失败: {}", e.toString());
      return false;
    }
  }

  /** 执行重载（已做签名校验）；成功后把基线更新为本次读取对应的 mtime/size。 */
  private boolean doReload(byte[] raw, long lm, long ls) {
    try (InputStream in = new java.io.ByteArrayInputStream(raw)) {
      boolean ok = reloader.reload(in);
      if (ok) {
        lastModified = lm;
        lastSize = ls;
      }
      return ok;
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件 reload 失败: {}", e.toString());
      return false;
    }
  }

  /** HMAC-SHA256 签名校验。 */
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
      // 常数时间比较，防按字节旁路（本地文件场景风险极低，属规范修正）
      boolean ok = java.security.MessageDigest.isEqual(
          actual.getBytes(java.nio.charset.StandardCharsets.UTF_8),
          expected.getBytes(java.nio.charset.StandardCharsets.UTF_8));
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
    if (reloader == null) return; // 子类尚未 setReloader
    try {
      long lm = file.lastModified();
      long ls = file.length();
      if (lm == lastModified && ls == lastSize) return;
      log.info("[ai-guard] 规则文件变化: old mtime={} size={}, new mtime={} size={}, 尝试 reload",
          lastModified, lastSize, lm, ls);
      byte[] raw = readAll(file);
      if (signingKey != null && !verifySignature(raw)) {
        log.warn("[ai-guard] 签名不匹配，跳过本次 reload");
        return;
      }
      boolean ok = doReload(raw, lm, ls);
      log.info("[ai-guard] 规则文件 reload 结果: {}", ok);
    } catch (Exception e) {
      log.warn("[ai-guard] 规则文件轮询异常: {}", e.toString());
    }
  }

  public boolean isDisabled() { return disabled; }

  public void shutdown() {
    if (executor != null) {
      try {
        executor.shutdownNow();
      } catch (Exception ignore) {
      }
    }
  }
}
