"""合规映射「命中可信度联动」回归。

需求背景：规则通测以 precision 优先，合规结论不能把疑似误报（示例语境降权、
占位值、低置信、未收录实体）计入法定敏感个人信息统计。本文件钉住：

- 逐条命中的证据等级 / 复核状态，及其输出不含明文值；
- 「全量口径 / 确认口径」两套计数与实体级确认数；
- 覆盖度自检（规则表实体是否全部收录）；
- 按 PIPL 第 55 条五项处理活动的 PIA 线索（第（三）项不可拆成三类）；
- JSON / CSV / SARIF / HTML / 控制台与工作台前端的联动字段。

法条文字与口径准确性由 test_compliance.py 负责，这里只验证联动与可机读性。
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from senscan import compliance as COMP
from senscan.models import Finding, Risk
from senscan.report import render_console, write_all, write_json
from senscan.scanner import scan

# 打散拼接，避免测试文件里出现完整凭据字面量
_SENTINEL = "Zx" + "9!Kq" + "7mN" + "p2wR"


def _f(entity: str, confidence: float, validation: str,
       reasons: tuple[str, ...] = (), rule_id: str = "r") -> Finding:
    return Finding(
        entity=entity, value=_SENTINEL, risk=Risk.HIGH,
        confidence=confidence, rule_id=rule_id, source="probe.log",
        offset=0, line=1, column=1, context="",
        validation=validation, reasons=reasons,
    )


class TestReviewFinding(unittest.TestCase):
    def test_verified_high_confidence_is_confirmed(self):
        r = COMP.review_finding(_f("ID_CARD", 0.95, "checksum"))
        self.assertEqual(r["review_status"], "confirmed")
        self.assertEqual(r["evidence_level"], "verified")
        self.assertEqual(r["confidence_band"], "high")
        self.assertEqual(r["review_reasons"], [])
        self.assertFalse(r["example_context_penalized"])

    def test_evidence_level_mapping(self):
        self.assertEqual(COMP.review_finding(_f("ID_CARD", 0.90, "context"))["evidence_level"],
                         "corroborated")
        self.assertEqual(COMP.review_finding(_f("ID_CARD", 0.90, "format"))["evidence_level"],
                         "format_only")

    def test_low_confidence_is_pending(self):
        r = COMP.review_finding(_f("ID_CARD", 0.60, "format"))
        self.assertEqual(r["review_status"], "needs_review")
        self.assertEqual(r["confidence_band"], "low")
        self.assertTrue(any("置信度" in x for x in r["review_reasons"]))
        self.assertIn("待复核", r["compliance_note"])

    def test_example_context_is_pending_even_when_verified(self):
        r = COMP.review_finding(_f("ID_CARD", 0.80, "checksum",
                                   ("示例/占位语境「e.g.」（降权）",)))
        self.assertEqual(r["review_status"], "needs_review")
        self.assertTrue(r["example_context_penalized"])
        self.assertTrue(any("示例/占位语境" in x for x in r["review_reasons"]))

    def test_placeholder_reason_is_pending(self):
        r = COMP.review_finding(_f("PASSWORD", 0.80, "format",
                                   ("疑似占位/脱敏值（降权）",)))
        self.assertEqual(r["review_status"], "needs_review")
        self.assertTrue(r["example_context_penalized"])

    def test_unclassified_entity_is_pending(self):
        r = COMP.review_finding(_f("MY_CORP_THING", 0.95, "checksum"))
        self.assertEqual(r["review_status"], "needs_review")
        self.assertTrue(any("未收录" in x for x in r["review_reasons"]))

    def test_annotate_finding_never_leaks_value(self):
        f = _f("ID_CARD", 0.60, "format", ("示例/占位语境「e.g.」（降权）",))
        a = COMP.annotate_finding(f)
        self.assertEqual(a["data_category"], "pipl_sensitive")
        self.assertEqual(a["review_status"], "needs_review")
        self.assertTrue(a["needs_review"])
        self.assertIn("第 28 条", "".join(a["references"]))
        blob = json.dumps(a, ensure_ascii=False)
        self.assertNotIn(_SENTINEL, blob)
        self.assertNotIn("probe.log", blob)


class TestDualCounting(unittest.TestCase):
    def test_legacy_payload_stays_compatible(self):
        p = COMP.build_payload(["ID_CARD", "PHONE", "API_KEY", "IMEI"])
        s = p["summary"]
        self.assertEqual(s["pipl_sensitive_count"], 1)
        self.assertEqual(s["gb_sensitive_count"], 1)
        self.assertFalse(s["review_assessed"])
        self.assertIsNone(s["pipl_sensitive_confirmed_count"])
        self.assertIsNone(s["review_pending_count"])
        self.assertIsNone(p["by_entity"]["ID_CARD"]["confirmed_hits"])
        self.assertFalse(p["pia_assessment"]["assessed"])
        self.assertEqual(p["pia_assessment"]["activities"][0]["status"],
                         "needs_confirmation")

    def test_pending_hit_not_counted_as_pipl_sensitive(self):
        fs = [
            _f("ID_CARD", 0.95, "checksum"),
            _f("ID_CARD", 0.60, "format", ("示例/占位语境「e.g.」（降权）",)),
        ]
        p = COMP.build_payload([f.entity for f in fs], findings=fs)
        s = p["summary"]
        self.assertEqual(s["pipl_sensitive_count"], 2)          # 全量线索
        self.assertEqual(s["pipl_sensitive_confirmed_count"], 1)  # 确认口径
        self.assertEqual(s["review_pending_count"], 1)
        self.assertEqual(s["confirmed_total"], 1)
        self.assertEqual(s["low_confidence_count"], 1)
        self.assertEqual(s["example_context_count"], 1)
        self.assertEqual(p["by_entity"]["ID_CARD"]["hits"], 2)
        self.assertEqual(p["by_entity"]["ID_CARD"]["confirmed_hits"], 1)
        self.assertEqual(p["by_entity"]["ID_CARD"]["review_pending_hits"], 1)
        self.assertEqual(p["review"]["by_status"], {"confirmed": 1, "needs_review": 1})

    def test_all_pending_marks_pia_needs_review(self):
        fs = [_f("ID_CARD", 0.60, "format"), _f("ID_CARD", 0.62, "format")]
        p = COMP.build_payload([f.entity for f in fs], findings=fs)
        self.assertEqual(p["summary"]["pipl_sensitive_confirmed_count"], 0)
        a = p["pia_assessment"]["activities"][0]
        self.assertEqual(a["status"], "needs_review")
        self.assertIn("均标注待复核", a["basis"])

    def test_confirmed_sensitive_triggers_pia_item_one(self):
        p = COMP.build_payload(["ID_CARD"], findings=[_f("ID_CARD", 0.95, "checksum")])
        a = p["pia_assessment"]["activities"][0]
        self.assertEqual(a["status"], "triggered")
        self.assertIn("事前 PIA", a["basis"])

    def test_confidence_note_is_explicit(self):
        self.assertIn("不计入法定敏感个人信息确认数", COMP.CONFIDENCE_NOTE)
        self.assertIn("两套口径都不是法律结论", COMP.CONFIDENCE_NOTE)


class TestLegalAndCoverage(unittest.TestCase):
    def test_pia_has_exactly_five_pipl_55_items(self):
        pa = COMP.pia_assessment(1, 1)
        self.assertEqual([a["item"] for a in pa["activities"]],
                         ["第（一）项", "第（二）项", "第（三）项",
                          "第（四）项", "第（五）项"])
        self.assertTrue(pa["assessed"])

    def test_item_three_is_one_merged_scenario(self):
        pa = COMP.pia_assessment(0, 0)
        a = pa["activities"][2]
        self.assertIn("一项合并场景", a["activity"])
        for term in ("委托处理", "向其他个人信息处理者提供", "公开个人信息"):
            self.assertIn(term, a["activity"])
        self.assertIn("不可拆成三类", pa["note"])

    def test_non_detectable_activities_require_manual_confirmation(self):
        pa = COMP.pia_assessment(0, 0)
        for a in pa["activities"][1:]:
            self.assertEqual(a["status"], "needs_confirmation")
            self.assertIn("无法从文件判断", a["basis"])

    def test_cross_border_cites_export_rules(self):
        pa = COMP.pia_assessment(0, 0)
        refs = "".join(pa["activities"][3]["references"])
        self.assertIn("数据出境安全评估办法", refs)
        self.assertIn("个人信息出境标准合同办法", refs)

    def test_all_pia_references_exist_in_catalog(self):
        labels = {r["label"] for r in COMP.legal_catalog()}
        for a in COMP.pia_assessment(1, 1)["activities"]:
            for ref in a["references"]:
                self.assertIn(ref, labels)

    def test_coverage_is_complete(self):
        p = COMP.build_payload(["ID_CARD"], findings=[_f("ID_CARD", 0.95, "checksum")])
        c = p["coverage"]
        self.assertTrue(c["complete"])
        self.assertEqual(c["rule_entity_total"], len(COMP.ENTITY_MAP))
        self.assertEqual(c["catalog_entity_total"], len(COMP.ENTITY_MAP))
        self.assertEqual(c["rule_entities_unmapped"], [])

    def test_unmapped_entity_breaks_coverage_and_forces_review(self):
        p = COMP.build_payload(["MY_CORP_THING"],
                               findings=[_f("MY_CORP_THING", 0.95, "checksum")])
        c = p["coverage"]
        self.assertFalse(c["complete"])
        self.assertEqual(c["hit_entities_unmapped"], ["MY_CORP_THING"])
        self.assertEqual(c["unmapped_hit_count"], 1)
        self.assertEqual(p["summary"]["review_pending_count"], 1)


class TestReportIntegration(unittest.TestCase):
    def _result(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "a.log").write_text("idcard: 11010519491231002X\n", encoding="utf-8")
            r = scan([str(d / "a.log")])
            # 追加一条「被示例语境降权但仍保留」的弱线索，端到端验证确认口径
            r.findings.append(_f("ID_CARD", 0.60, "format",
                                 ("示例/占位语境「e.g.」（降权）",),
                                 rule_id="cn-id-card"))
            return r

    def test_json_has_per_finding_review_and_dual_summary(self):
        r = self._result()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.json"
            write_json(r, p)
            doc = json.loads(p.read_text(encoding="utf-8"))
        c = doc["compliance"]
        self.assertTrue(c["summary"]["review_assessed"])
        self.assertEqual(c["summary"]["pipl_sensitive_count"], 2)
        self.assertEqual(c["summary"]["pipl_sensitive_confirmed_count"], 1)
        self.assertEqual(c["summary"]["review_pending_count"], 1)
        self.assertIn("coverage", c)
        self.assertIn("pia_assessment", c)
        self.assertIn("review", c)
        pending = [f for f in doc["findings"]
                   if f["compliance"]["review_status"] == "needs_review"]
        self.assertEqual(len(pending), 1)
        self.assertTrue(pending[0]["compliance"]["needs_review"])
        self.assertIn("待复核", pending[0]["compliance"]["compliance_note"])
        self.assertEqual(pending[0]["compliance"]["evidence_level"], "format_only")
        for f in doc["findings"]:
            for k in ("evidence_level", "review_status", "review_reasons",
                      "confidence_band", "compliance_note"):
                self.assertIn(k, f["compliance"])

    def test_all_formats_carry_review_and_no_plaintext_when_redacted(self):
        r = self._result()
        with tempfile.TemporaryDirectory() as td:
            out = write_all(r, Path(td) / "out",
                            ("json", "csv", "sarif", "html"), redact=True)
            blob = "".join(p.read_text(encoding="utf-8", errors="replace") for p in out)
            self.assertNotIn(_SENTINEL, blob)
            head = next(p for p in out if p.suffix == ".csv").read_text(
                encoding="utf-8-sig").splitlines()[0]
            for col in ("evidence_level", "review_status", "compliance_note"):
                self.assertIn(col, head)
            sar = json.loads(next(p for p in out if p.suffix == ".sarif").read_text(
                encoding="utf-8"))
            props = sar["runs"][0]["results"][0]["properties"]
            for k in ("evidence_level", "review_status", "compliance_review_reasons"):
                self.assertIn(k, props)
            html = next(p for p in out if p.suffix == ".html").read_text(encoding="utf-8")
            for token in ("可信度联动与覆盖度自检", "按处理活动的 PIA 判定",
                          "待复核命中", "合规线索", "确认口径"):
                self.assertIn(token, html)

    def test_console_shows_confirmed_over_total(self):
        r = self._result()
        line = next(l for l in render_console(r).splitlines() if "合规映射" in l)
        self.assertIn("1/2", line)
        self.assertIn("待复核命中 1", line)


class TestWebUI(unittest.TestCase):
    def test_review_panel_and_fields_present(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "senscan" / "web" / "index.html").read_text(encoding="utf-8")
        for token in ("compReview", "compReviewBrief", "compReviewBody",
                      "pipl_sensitive_confirmed_count", "review_pending_count",
                      "pia_assessment", "confirmed_hits", "review_pending_hits"):
            self.assertIn(token, html)


if __name__ == "__main__":
    unittest.main()
