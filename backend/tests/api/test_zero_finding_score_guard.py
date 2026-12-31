"""
零发现评分防呆 + 质量分去覆盖率缩放回归（2026-12-31）.

老板确认项：
1. quality_score 不再乘以覆盖率缩放（覆盖率仅参考，不影响结论/评分）；
   其他维度（验证覆盖率 40% / 误报率 30% / 平均置信度 30%）保持不变.
2. 0 findings 正常完成（gaps=False）不得显示 100 分：security_score 与
   quality_score 均防呆记 0.0，并在 observations 留 scoring_gap/note
   「零发现，无可评证据，防呆记 0」；真实缺口（gaps=True）仍返回 None.

注意：主控同步项1已删除覆盖率门禁——fixture 不依赖 coverage 门禁/coverage_bypassed.
"""
from app.api.v1.endpoints.agent_tasks import (
    ZERO_FINDING_SCORE_GAP,
    ZERO_FINDING_SCORE_GUARD_NOTE,
    _build_zero_finding_scoring_guard_observation,
    _calculate_quality_score,
    _calculate_security_score,
)


class TestZeroFindingScoreGuard:
    def test_security_zero_findings_normal_not_100(self):
        score = _calculate_security_score([], gaps=False)
        assert score == 0.0
        assert score != 100.0

    def test_quality_zero_findings_normal_not_100(self):
        score = _calculate_quality_score(
            [], verified_count=0, coverage_covered=0, coverage_total=10,
            saved_count=0, gaps=False)
        assert score == 0.0
        assert score != 100.0

    def test_zero_finding_guard_observation_has_note_and_gap(self):
        obs = _build_zero_finding_scoring_guard_observation(gaps=False)
        assert obs["gate"] == "scoring_zero_findings_guard"
        assert obs["scoring_gap"] == ZERO_FINDING_SCORE_GAP
        assert obs["note"] == ZERO_FINDING_SCORE_GUARD_NOTE
        assert "零发现" in obs["note"] and "防呆" in obs["note"]
        assert obs["time"]

    def test_gaps_still_none_not_zero(self):
        """真实缺口（审计未完整收口）降级逻辑保持不变：无法评分 → None."""
        assert _calculate_security_score([], gaps=True) is None
        assert _calculate_quality_score(
            [], verified_count=0, coverage_covered=0, coverage_total=10,
            saved_count=0, gaps=True) is None
        obs = _build_zero_finding_scoring_guard_observation(gaps=True)
        assert obs["scoring_gap"] == ZERO_FINDING_SCORE_GAP
        assert "null" in obs["note"]


class TestFindingsKeepOriginalAlgorithm:
    def test_security_with_findings_unchanged(self):
        findings = [
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "medium"},
        ]
        # 100 - 25 - 15 - 8 = 52（与既有扣分制一致）
        assert _calculate_security_score(findings, gaps=False) == 52.0
        assert _calculate_security_score(findings, gaps=True) == 52.0

    def test_quality_with_confirmed_findings_unchanged_and_no_coverage_scaling(self):
        findings = [
            {"severity": "high", "verification_status": "confirmed",
             "ai_confidence": 0.9},
            {"severity": "low", "verification_status": "not_reproducible",
             "ai_confidence": 0.5},
        ]
        # 验证覆盖率 1/2*40=20；误报率 0*30=30；平均置信度 0.7*30=21 → 71
        full_cov = _calculate_quality_score(
            findings, verified_count=1, coverage_covered=10, coverage_total=10,
            saved_count=2, gaps=False)
        zero_cov = _calculate_quality_score(
            findings, verified_count=1, coverage_covered=0, coverage_total=10,
            saved_count=2, gaps=False)
        half_cov = _calculate_quality_score(
            findings, verified_count=1, coverage_covered=5, coverage_total=10,
            saved_count=2, gaps=False)
        assert full_cov == zero_cov == half_cov == 71.0

    def test_quality_false_positive_and_confidence_dimensions_unchanged(self):
        findings = [
            {"severity": "high", "verification_status": "false_positive",
             "ai_confidence": 0.8},
            {"severity": "low", "verification_status": "confirmed",
             "ai_confidence": 0.6},
        ]
        # 验证覆盖率 1/2*40=20；误报率 1/2 → (1-0.5)*30=15；均值 0.7*30=21 → 56
        score = _calculate_quality_score(
            findings, verified_count=1, coverage_covered=0, coverage_total=10,
            saved_count=2, gaps=False)
        assert score == 56.0

    def test_quality_other_findings_not_forced_zero(self):
        """有 findings（即便未 confirmed）仍按原算法给分，不被零发现防呆误伤."""
        findings = [
            {"severity": "medium", "verification_status": "static_confirmed",
             "ai_confidence": 0.8},
        ]
        score = _calculate_quality_score(
            findings, verified_count=0, coverage_covered=0, coverage_total=10,
            saved_count=1, gaps=False)
        # 验证覆盖率 0*40=0；误报率 0*30=30；置信度 0.8*30=24 → 54
        assert score == 54.0
