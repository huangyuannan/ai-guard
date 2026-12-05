package com.tradediary.aiguard;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 热加载端到端验证：指向临时目录真实文件（file: 路径 + 1s 轮询），
 * 运行中改写规则文件加入一条自定义规则，无需重启即生效。
 */
@SpringBootTest(properties = {
    "ai.guard.rules-watch-interval=1s",
    "ai.guard.dry-run=false"
})
class AiGuardRuleFileWatcherTest {

  static final File RULES_FILE;

  static {
    try {
      RULES_FILE = File.createTempFile("ai-guard-hotrules", ".yaml");
      // 初始为空文件：启动时 apply 解析失败只告警，不影响装配
    } catch (Exception e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  @DynamicPropertySource
  static void rulesFile(DynamicPropertyRegistry registry) {
    registry.add("ai.guard.rules-file", () -> "file:" + RULES_FILE.getAbsolutePath());
  }

  @AfterAll
  static void cleanup() {
    RULES_FILE.delete();
  }

  @Autowired
  AiGuard aiGuard;

  @Test
  void editedRuleFileTakesEffectWithoutRestart() throws Exception {
    String phrase = "热重载暗号测试";
    assertFalse(aiGuard.checkInput(phrase).blocked(), "初始文件为空，新规则不应存在");
    String yaml = "input:\n"
        + "  custom:\n"
        + "    - id: hot-w-1\n"
        + "      category: DATA_EXFIL\n"
        + "      pattern: \"" + phrase + "\"\n"
        + "      score: 50\n";
    Files.write(RULES_FILE.toPath(), yaml.getBytes(StandardCharsets.UTF_8));
    // 轮询断言（最多 10 秒，间隔 1s）：避免固定 sleep 的时序抖动
    long deadline = System.currentTimeMillis() + 10_000L;
    boolean blocked = false;
    while (System.currentTimeMillis() < deadline) {
      if (aiGuard.checkInput(phrase).blocked()) {
        blocked = true;
        break;
      }
      Thread.sleep(200);
    }
    assertTrue(blocked, "改写规则文件后应无需重启热加载生效");
  }
}
