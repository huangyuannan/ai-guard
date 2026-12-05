package com.tradediary.aiguard;

import com.tradediary.aiguard.audit.AuditEvent;
import com.tradediary.aiguard.insight.InsightAggregator;
import com.tradediary.aiguard.insight.RuleStat;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 观察期洞察聚合：按规则汇总命中/豁免，定位疑似误报规则。 */
class InsightAggregatorTest {

  static AuditEvent ev(String type, String action, long uid, String ip, String... ruleIds) {
    return new AuditEvent(Instant.parse("2026-11-03T10:00:00Z"), type, uid, ip, "/api/ai/chat",
        Arrays.asList(ruleIds), 40, action, "片段");
  }

  @Test
  void aggregatesPerRule() {
    List<AuditEvent> events = new ArrayList<>();
    events.add(ev("INPUT", "BLOCK", 7, "1.1.1.1", "io-cn-1"));
    events.add(ev("INPUT", "DRY_RUN", 7, "1.1.1.1", "io-cn-1"));
    events.add(ev("INPUT", "DRY_RUN", 8, "2.2.2.2", "io-cn-2"));

    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(events);
    assertEquals(3, r.totalEvents());
    RuleStat s1 = r.byRule().get("io-cn-1");
    assertEquals(2, s1.detected());
    assertEquals(1, s1.blocked());
    assertEquals(1, s1.dryRun());
    assertEquals(1, s1.userCount());
    assertEquals(1, s1.ipCount());
    assertEquals(0, s1.exempted());
    assertEquals(0d, s1.falsePositiveRate(), 0.001);
  }

  @Test
  void exemptedCountsAsFalsePositive() {
    List<AuditEvent> events = new ArrayList<>();
    events.add(ev("INPUT", "DRY_RUN", 7, "1.1.1.1", "io-cn-1"));
    events.add(ev("ALLOWLIST", "PASS", 7, "1.1.1.1", "io-cn-1"));
    events.add(ev("ALLOWLIST", "PASS", 7, "1.1.1.1", "io-cn-1"));

    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(events);
    RuleStat s1 = r.byRule().get("io-cn-1");
    assertEquals(1, s1.detected());
    assertEquals(2, s1.exempted());
    assertEquals(2.0 / 3.0, s1.falsePositiveRate(), 0.001);
    assertEquals(2, r.exemptInstances());
    assertEquals(2.0 / 3.0, r.overallFalsePositiveRate(), 0.001);
  }

  @Test
  void suspectedFalsePositivesRankedByRate() {
    List<AuditEvent> events = new ArrayList<>();
    // io-cn-1：2 次命中 + 3 次豁免 → 0.6
    events.add(ev("INPUT", "DRY_RUN", 7, "1.1.1.1", "io-cn-1"));
    events.add(ev("INPUT", "DRY_RUN", 7, "1.1.1.1", "io-cn-1"));
    for (int i = 0; i < 3; i++) events.add(ev("ALLOWLIST", "PASS", 7, "1.1.1.1", "io-cn-1"));
    // io-cn-2：10 次命中 + 1 次豁免 → 0.09
    for (int i = 0; i < 10; i++) events.add(ev("INPUT", "BLOCK", 8, "2.2.2.2", "io-cn-2"));
    events.add(ev("ALLOWLIST", "PASS", 8, "2.2.2.2", "io-cn-2"));

    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(events);
    List<RuleStat> suspects = r.suspectedFalsePositives();
    assertEquals(1, suspects.size());
    assertEquals("io-cn-1", suspects.get(0).ruleId());
  }

  @Test
  void tooFewSamplesNotFlagged() {
    List<AuditEvent> events = new ArrayList<>();
    events.add(ev("INPUT", "DRY_RUN", 7, "1.1.1.1", "io-cn-1"));
    events.add(ev("ALLOWLIST", "PASS", 7, "1.1.1.1", "io-cn-1"));
    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(events);
    assertTrue(r.suspectedFalsePositives().isEmpty(), "样本不足不应下结论");
  }

  @Test
  void rankedByHitsDescending() {
    List<AuditEvent> events = new ArrayList<>();
    events.add(ev("INPUT", "BLOCK", 7, "1.1.1.1", "a-rule"));
    events.add(ev("INPUT", "BLOCK", 7, "1.1.1.1", "b-rule"));
    events.add(ev("INPUT", "BLOCK", 7, "1.1.1.1", "b-rule"));
    List<RuleStat> ranked = new InsightAggregator().aggregate(events).rankedByHits();
    assertEquals("b-rule", ranked.get(0).ruleId());
    assertEquals("a-rule", ranked.get(1).ruleId());
  }

  @Test
  void emptyInputYieldsEmptyReport() {
    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(Collections.<AuditEvent>emptyList());
    assertEquals(0, r.totalEvents());
    assertEquals(0, r.exemptInstances());
    assertEquals(0d, r.overallFalsePositiveRate(), 0.001);
    assertTrue(r.suspectedFalsePositives().isEmpty());
  }

  @Test
  void nullInputIsSafe() {
    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(null);
    assertEquals(0, r.totalEvents());
  }

  @Test
  void multiRuleEventCountsEachRule() {
    List<AuditEvent> events = new ArrayList<>();
    events.add(ev("INPUT", "BLOCK", 7, "1.1.1.1", "io-cn-1", "ps-cn-1"));
    InsightAggregator.InsightReport r = new InsightAggregator().aggregate(events);
    assertEquals(1, r.byRule().get("io-cn-1").detected());
    assertEquals(1, r.byRule().get("ps-cn-1").detected());
  }

  @Test
  void lastSeenTracksLatest() {
    List<AuditEvent> events = new ArrayList<>();
    events.add(new AuditEvent(Instant.parse("2026-11-01T10:00:00Z"), "INPUT", 7, "1.1.1.1",
        "/api/ai/chat", Collections.singletonList("io-cn-1"), 40, "BLOCK", ""));
    events.add(new AuditEvent(Instant.parse("2026-11-03T10:00:00Z"), "INPUT", 7, "1.1.1.1",
        "/api/ai/chat", Collections.singletonList("io-cn-1"), 40, "BLOCK", ""));
    RuleStat st = new InsightAggregator().aggregate(events).byRule().get("io-cn-1");
    assertEquals(Instant.parse("2026-11-03T10:00:00Z"), st.lastSeen());
  }
}
