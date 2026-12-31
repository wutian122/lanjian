"""自动验证 ≥95%：Tomcat golden 集（8 条）端到端状态机回归。

数据来源：2026-12-29 生产复测任务 2d60804c 的 8 findings，经源码实证 + JDK11
沙箱复核标注：
- F0 SSIExec（allowExec=false 默认）→ 条件型真 -> conditional_confirmed
- F1 DefaultServlet XSLT XXE（listings=false/xslt null 默认）→ 条件型真 -> conditional_confirmed
- F2 WebdavResolver 忽略外部实体 → false_positive
- F3 JspDocumentParser LocalResolver blockExternal 默认 true → false_positive
- F4 HTMLManagerServlet 剥离路径前缀 → false_positive
- F5 SSIServletExternalResolver context.getResource 仅 webapp URL → false_positive
- F6 DefaultServlet doPut readOnly=true 默认 → false_positive
- F7 ELProcessor.eval API 设计无入口 → false_positive

本测试锁定：状态机 + 前提/缓解门 + 动态证据共同判定的 exact accuracy 100%
（二元「真实漏洞」判别 precision/recall 1.0），满足老板 ≥95% 口径。
"""
import json
from pathlib import Path

from app.services.agent.agents.verification import (
    VerificationAgent,
    assess_precondition_mitigation,
    compute_verification_status,
)

FIXTURE = Path(__file__).parent / "fixtures" / "verification_golden_tomcat.json"


def _load_cases():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def _agent():
    agent = VerificationAgent.__new__(VerificationAgent)

    class _Cfg:
        name = "Verification"

    agent.config = _Cfg()
    agent._sandbox_attempts = []
    agent._runtime_attempts_by_finding_id = {}
    agent._project_root = None
    return agent


def _eval_case(case: dict):
    """把 fixture 组装成 normalize 入参并走真实状态机（含前提门）。"""
    finding = dict(case["finding"])
    finding["_source_text"] = case["source_text"]
    finding["_config_text"] = case["config_text"]
    finding["_related_source_text"] = case["related_source_text"]
    finding["sandbox_attempts"] = list(case["sandbox_attempts"])
    agent = _agent()
    normalized = agent._normalize_verification_outcome(finding)
    gate = normalized.get("precondition_gate") or {}
    return normalized, gate


class TestTomcatGoldenVerification:
    def test_golden_exact_status_all_eight(self):
        cases = _load_cases()
        assert len(cases) == 8
        mismatches = []
        for case in cases:
            normalized, gate = _eval_case(case)
            if normalized["verification_status"] != case["expected_status"]:
                mismatches.append(
                    (case["case_id"], case["expected_status"],
                     normalized["verification_status"], gate)
                )
            # 条件型/默认确认必须带源码前提门证据；FP 必须有 mitigation
            if case["expected_status"] in ("confirmed", "conditional_confirmed"):
                assert gate.get("source_checked") is True, case["case_id"]
            else:
                assert gate.get("verdict") == "mitigated", case["case_id"]
                assert gate.get("mitigations"), case["case_id"]
        assert mismatches == [], f"golden 状态不一致: {mismatches}"

    def test_golden_binary_accuracy_precision_recall_ge_95(self):
        """二元真实漏洞判别的 accuracy/precision/recall 均 >= 0.95（本集 100%）。"""
        cases = _load_cases()
        tp = fp = tn = fn = 0
        for case in cases:
            normalized, _gate = _eval_case(case)
            predicted_real = normalized["verification_status"] in (
                "confirmed", "conditional_confirmed",
            )
            truth = bool(case["truth_real"])
            if predicted_real and truth:
                tp += 1
            elif predicted_real and not truth:
                fp += 1
            elif not predicted_real and not truth:
                tn += 1
            else:
                fn += 1
        total = tp + fp + tn + fn
        accuracy = (tp + tn) / total
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        assert total == 8
        assert accuracy >= 0.95, (accuracy, tp, fp, tn, fn)
        assert precision >= 0.95, (precision, tp, fp)
        assert recall >= 0.95, (recall, tp, fn)
        # 本集黄金标准：2 条条件型真、6 条误报
        assert (tp, fp, tn, fn) == (2, 0, 6, 0)

    def test_verified_count_semantics_new(self):
        """verified_count 只计默认可达 confirmed；conditional 单列；static 候选不计。"""
        from app.models.agent_task import (
            VERIFIED_COUNT_STATUSES,
            finding_counts_as_verified,
        )

        cases = {c["case_id"]: c for c in _load_cases()}
        f0, _ = _eval_case(cases["F0_ssi_exec"])
        f1, _ = _eval_case(cases["F1_xslt_xxe"])
        assert f0["verification_status"] == "conditional_confirmed"
        assert f1["verification_status"] == "conditional_confirmed"
        assert f0["is_verified"] is True  # 条件型动态成立（单列，不进 verified_count）
        assert f1["is_verified"] is True
        assert finding_counts_as_verified(f0) is False
        assert finding_counts_as_verified(f1) is False
        assert set(VERIFIED_COUNT_STATUSES) == {"confirmed"}

    def test_gate_struct_fields(self):
        cases = {c["case_id"]: c for c in _load_cases()}
        for case in cases.values():
            gate = assess_precondition_mitigation(
                case["finding"],
                source_text=case["source_text"],
                config_text=case["config_text"],
                related_text=case["related_source_text"],
            )
            for key in (
                "version", "source_checked", "default_config_reachable",
                "attacker_control", "mitigations", "required_preconditions",
                "reasons", "verdict",
            ):
                assert key in gate, (case["case_id"], key)

    def test_f1_dynamic_proof_required_not_static_only(self):
        """F1 只有静态证据（旧任务）不得升条件确认；有动态哨兵证据才条件确认。"""
        case = next(c for c in _load_cases() if c["case_id"] == "F1_xslt_xxe")
        finding = dict(case["finding"])
        finding["_source_text"] = case["source_text"]
        gate = assess_precondition_mitigation(
            finding, source_text=case["source_text"], config_text=case["config_text"]
        )
        finding["precondition_gate"] = gate
        static_attempt = {
            "success": True, "exit_code": 0, "static_evidence": True,
            "evidence_summary": "STATIC_CONFIRMED: TransformerFactory sink pattern found",
        }
        status, is_verified, _notes = compute_verification_status(
            finding, [static_attempt]
        )
        assert status == "static_confirmed"
        assert is_verified is False
        status2, is_verified2, _note2 = compute_verification_status(
            finding, case["sandbox_attempts"]
        )
        assert status2 == "conditional_confirmed"
        assert is_verified2 is True
