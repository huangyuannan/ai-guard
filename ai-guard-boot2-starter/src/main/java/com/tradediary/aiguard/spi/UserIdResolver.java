package com.tradediary.aiguard.spi;

import javax.servlet.http.HttpServletRequest;

/**
 * 限流用 userId 解析 SPI（javax 版，与 boot3 适配层的 jakarta 版同名同签名）。
 * 背景：限流 Filter 执行早于 Spring MVC 拦截器，读不到拦截器注入的 userId attribute，
 * 应用侧可注册本接口 bean（如从 Bearer token 解析），未提供时退化为纯 IP 限流。
 */
public interface UserIdResolver {
  /** 返回当前请求的用户 id；无法识别返回 -1（匿名）。 */
  long resolveUserId(HttpServletRequest request);
}
