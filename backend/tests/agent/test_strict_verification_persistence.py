from app.models.agent_task import AgentFinding, VerificationStatus


def test_agent_finding_has_verification_status_column():
    assert hasattr(AgentFinding, "verification_status")


def test_verification_status_values_are_six_state_set():
    """2026-12-30：新增 conditional_confirmed；static_confirmed 保留为静态候选。"""
    assert VerificationStatus.CONFIRMED == "confirmed"
    assert VerificationStatus.CONDITIONAL_CONFIRMED == "conditional_confirmed"
    assert VerificationStatus.STATIC_CONFIRMED == "static_confirmed"
    assert VerificationStatus.FALSE_POSITIVE == "false_positive"
    assert VerificationStatus.NOT_REPRODUCIBLE == "not_reproducible"
    assert VerificationStatus.NEEDS_CONTEXT == "needs_context"
    assert VerificationStatus.ALL == {
        "confirmed",
        "conditional_confirmed",
        "static_confirmed",
        "false_positive",
        "not_reproducible",
        "needs_context",
    }