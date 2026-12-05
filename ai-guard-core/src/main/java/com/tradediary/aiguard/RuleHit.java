package com.tradediary.aiguard;

import com.tradediary.aiguard.core.RuleCategory;

import java.util.Objects;

/** 一条规则的命中记录。matchedSnippet 为归一化文本中命中的片段（截断，供审计展示）。 */
public final class RuleHit {

  private final String id;
  private final RuleCategory category;
  private final int score;
  private final String matchedSnippet;

  public RuleHit(String id, RuleCategory category, int score, String matchedSnippet) {
    this.id = id;
    this.category = category;
    this.score = score;
    this.matchedSnippet = matchedSnippet;
  }

  public String id() { return id; }
  public RuleCategory category() { return category; }
  public int score() { return score; }
  public String matchedSnippet() { return matchedSnippet; }

  @Override
  public boolean equals(Object o) {
    if (this == o) return true;
    if (!(o instanceof RuleHit)) return false;
    RuleHit other = (RuleHit) o;
    return score == other.score
        && Objects.equals(id, other.id)
        && category == other.category
        && Objects.equals(matchedSnippet, other.matchedSnippet);
  }

  @Override
  public int hashCode() {
    return Objects.hash(id, category, score, matchedSnippet);
  }

  @Override
  public String toString() {
    return "RuleHit[id=" + id + ", category=" + category + ", score=" + score
        + ", matchedSnippet=" + matchedSnippet + "]";
  }
}
