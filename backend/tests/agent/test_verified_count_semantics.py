"""2026-12-30 自动验证口径：verified_count 语义测试。

verified_count 只统计「默认配置可达的动态 confirmed」（is_verified=True）；
conditional_confirmed（非默认前提条件型）单列；static_confirmed 降档静态候选
（is_verified=False）不计入计数；其余状态一律排除。
"""
from app.models.agent_task import (
    VERIFIED_COUNT_STATUSES,
    finding_counts_as_verified,
)


def test_verified_count_statuses_only_confirmed():
    assert set(VERIFIED_COUNT_STATUSES) == {"confirmed"}


def test_confirmed_with_is_verified_counts():
    assert finding_counts_as_verified(
        {"verification_status": "confirmed", "is_verified": True}
    ) is True


def test_conditional_confirmed_not_counted_in_verified_count():
    assert finding_counts_as_verified(
        {"verification_status": "conditional_confirmed", "is_verified": True}
    ) is False


def test_static_confirmed_not_counted_even_if_flag_true():
    assert finding_counts_as_verified(
        {"verification_status": "static_confirmed", "is_verified": True}
    ) is False
    assert finding_counts_as_verified(
        {"verification_status": "static_confirmed", "is_verified": False}
    ) is False


def test_other_statuses_not_counted_even_if_is_verified_true():
    for status in ("not_reproducible", "needs_context", "false_positive"):
        assert finding_counts_as_verified(
            {"verification_status": status, "is_verified": True}
        ) is False


def test_confirmed_without_is_verified_not_counted():
    assert finding_counts_as_verified(
        {"verification_status": "confirmed", "is_verified": False}
    ) is False
