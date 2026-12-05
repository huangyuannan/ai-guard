package com.tradediary.aiguard.web;

import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.audit.AuditRecorder;
import com.tradediary.aiguard.ban.BanStore;
import com.tradediary.aiguard.config.AiGuardProperties;
import com.tradediary.aiguard.metrics.GuardMetrics;
import com.tradediary.aiguard.metrics.NoopGuardMetrics;
import com.tradediary.aiguard.rate.RateLimiter;
import com.tradediary.aiguard.spi.UserIdResolver;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Collections;
import java.util.List;

/**
 * AI 端点限流过滤器（javax 版，与 boot3 适配层逐行一致，仅 servlet API 与 Java 8 语法差异）：
 * 只按 IP(+userId) 计数，不读请求体。
 * 命中配置路径（Ant 多段通配）才生效；超限直接 429 + {"error":"..."}，不进 MVC。
 */
public class AiGuardRateLimitFilter extends OncePerRequestFilter {

  private final AiGuardProperties props;
  private final RateLimiter limiter;
  private final AuditRecorder audit;
  private final UserIdResolver resolver; // 可为 null（退化纯 IP）
  private final BanStore banManager; // 可为 null（未启用自动封禁）
  private final GuardMetrics metrics;
  private final AntPathMatcher matcher = new AntPathMatcher();

  public AiGuardRateLimitFilter(AiGuardProperties props, RateLimiter limiter,
                                AuditRecorder audit, UserIdResolver resolver) {
    this(props, limiter, audit, resolver, null);
  }

  public AiGuardRateLimitFilter(AiGuardProperties props, RateLimiter limiter,
                                AuditRecorder audit, UserIdResolver resolver,
                                BanStore banManager) {
    this(props, limiter, audit, resolver, banManager, null);
  }

  public AiGuardRateLimitFilter(AiGuardProperties props, RateLimiter limiter,
                                AuditRecorder audit, UserIdResolver resolver,
                                BanStore banManager, GuardMetrics metrics) {
    this.props = props;
    this.limiter = limiter;
    this.audit = audit;
    this.resolver = resolver;
    this.banManager = banManager;
    this.metrics = metrics != null ? metrics : new NoopGuardMetrics();
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    if ("OPTIONS".equalsIgnoreCase(request.getMethod())) return true; // 跳过 CORS 预检
    String uri = request.getRequestURI();
    // getRequestURI 含 contextPath：应用配了 server.servlet.context-path 时 Ant 路径永不匹配、
    // 限流整体静默失效，必须先剥掉 contextPath 再比对
    String ctx = request.getContextPath();
    if (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) {
      uri = uri.substring(ctx.length());
      if (uri.isEmpty()) uri = "/";
    }
    for (String p : props.getRateLimit().getPaths()) {
      if (matcher.match(p, uri)) return false;
    }
    return true;
  }

  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
      throws ServletException, IOException {
    AiGuardProperties.RateLimit cfg = props.getRateLimit();
    String ip = resolveIp(req, cfg.isTrustForwardedFor());
    long uid = -1;
    // uid 始终解析（不受 include-user-id 门控）：封禁 key 必须与 core 的 BanStore.banKey 一致，
    // 否则 include-user-id=false 时软/硬事件计数分裂、Filter 查不到 core 触发的封禁
    if (resolver != null) {
      try { uid = resolver.resolveUserId(req); } catch (Exception ignore) { /* 解析失败按匿名 */ }
    }
    // 限流桶 key：include-user-id=true 才按用户细分
    String key = ip + ":" + (cfg.isIncludeUserId() && uid >= 0 ? uid : "anon");
    String banKey = BanStore.banKey(ip, uid);
    if (banManager != null && banManager.isBanned(banKey)) {
      if (props.getAudit().isEnabled()) {
        audit.record(new AuditEvent(Instant.now(), "AUTO_BAN", Math.max(uid, 0), ip,
            req.getRequestURI(), Collections.singletonList("auto-ban"), 100, "BLOCK", ""));
      }
      metrics.recordBan("BLOCK");
      res.setStatus(403);
      res.setContentType("application/json; charset=utf-8");
      res.getWriter().write("{\"error\":\"请求异常次数过多，已被临时封禁，请稍后再试\"}");
      return;
    }
    if (!limiter.tryAcquire(key, cfg.getCapacity(), cfg.getWindow())) {
      if (props.getAudit().isEnabled()) {
        audit.record(new AuditEvent(Instant.now(), "RATE_LIMIT", Math.max(uid, 0), ip,
            req.getRequestURI(), Collections.singletonList("rate-limit"), 0, "BLOCK", ""));
      }
      metrics.recordRateLimitReject();
      if (banManager != null && banManager.recordBlock(banKey, false)) { // 限流 429 = 软事件
        metrics.recordBan("BAN"); // 封禁计数不受审计开关影响
        if (props.getAudit().isEnabled()) {
          audit.record(new AuditEvent(Instant.now(), "AUTO_BAN", Math.max(uid, 0), ip,
              req.getRequestURI(), Collections.singletonList("auto-ban"), 100, "BAN", ""));
        }
      }
      res.setStatus(429);
      res.setContentType("application/json; charset=utf-8");
      // Retry-After 按窗口时长给下限提示（403 不加：剩余封禁时长无 API 可查）
      res.setHeader("Retry-After", Long.toString(Math.max(1, cfg.getWindow().getSeconds())));
      res.getWriter().write("{\"error\":\"请求过于频繁，请稍后再试\"}");
      return;
    }
    chain.doFilter(req, res);
  }

  static String resolveIp(HttpServletRequest req, boolean trustForwardedFor) {
    if (trustForwardedFor) {
      String xff = req.getHeader("X-Forwarded-For");
      if (xff != null && !xff.trim().isEmpty()) {
        // 取最右段：nginx 默认追加语义下最右是第一个可信代理追加的真实客户端 IP，
        // 最左值由客户端自报、随机伪造 XFF 即可绕过限流/封禁
        int comma = xff.lastIndexOf(',');
        return (comma >= 0 ? xff.substring(comma + 1) : xff).trim();
      }
    }
    String addr = req.getRemoteAddr();
    return addr == null ? "unknown" : addr;
  }
}
