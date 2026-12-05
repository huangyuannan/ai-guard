package com.tradediary.aiguard.core;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * 一条检测规则。pattern 针对 TextNormalizer 归一化后（小写 / NFKC / 折叠空白）的文本匹配。
 * score 为命中权重，多条命中求和封顶 100。
 */
public final class GuardRule {

  private final String id;
  private final RuleCategory category;
  private final Pattern pattern;
  private final int score;
  private final String description;

  public GuardRule(String id, RuleCategory category, Pattern pattern, int score, String description) {
    this.id = id;
    this.category = category;
    this.pattern = pattern;
    this.score = score;
    this.description = description;
  }

  public String id() { return id; }
  public RuleCategory category() { return category; }
  public Pattern pattern() { return pattern; }
  public int score() { return score; }
  public String description() { return description; }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof GuardRule)) return false;
    GuardRule other = (GuardRule) o;
    return score == other.score
        && Objects.equals(id, other.id)
        && category == other.category
        && Objects.equals(pattern, other.pattern)
        && Objects.equals(description, other.description);
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, category, pattern, score, description);
  }

  @Override
  public String toString() {
    return "GuardRule[id=" + id + ", category=" + category + ", pattern=" + pattern
        + ", score=" + score + ", description=" + description + "]";
  }
}
