package com.tradediary.aiguard;

import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** 集成测试用最小应用：一个受护栏路径保护的端点 + 一个不受影响的端点。 */
@SpringBootConfiguration
@EnableAutoConfiguration
@RestController
public class TestApp {

  @PostMapping("/api/ai/test")
  public String ai() {
    return "ok";
  }

  @GetMapping("/other")
  public String other() {
    return "ok";
  }

  public static void main(String[] args) {
    // 测试入口不需要真正 main
  }
}
