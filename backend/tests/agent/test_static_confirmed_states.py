"""B3 严标准 + static_confirmed 状态测试。"""
from app.models.agent_task import VerificationStatus
from app.services.agent.agents.verification import VerificationAgent


def test_static_confirmed_is_valid_status():
    assert VerificationStatus.STATIC_CONFIRMED == "static_confirmed"
    assert VerificationStatus.STATIC_CONFIRMED in VerificationStatus.ALL


def test_confirmed_with_vuln_evidence_stays_confirmed():
    agent = VerificationAgent.__new__(VerificationAgent)
    finding = {
        "verification_status": "confirmed",
        "file_path": "app.py",
        "line_start": 10,
        "sandbox_attempts": [
            {
                "success": True,
                "exit_code": 0,
                "target_ref": "app.py:10",
                "expected_nonce": "1671486ae81a43f2ae2da86ab90e8981",
                "proof_token": "SQL_POC_1671486ae81a43f2ae2da86ab90e8981",
                "template_kind": "target_causal",
                "nonce_provenance": "server_registered",
                "evidence_summary": (
                    "VULNERABILITY_CONFIRMED: SSTI verified; "
                    "proof_token=SQL_POC_1671486ae81a43f2ae2da86ab90e8981"
                ),
            }
        ],
    }
    normalized = agent._normalize_verification_outcome(finding)
    assert normalized["verification_status"] == "confirmed"
    assert normalized["is_verified"] is True


def test_no_sandbox_no_attempts_soft_evidence_stays_needs_context():
    """Task 6（spec b 条）：零沙箱 attempt 时四件套齐备也不得升级 static_confirmed——
    软证据是"有真实尝试无动态铁证"的代码推理补充，不是零执行洗白通道。"""
    agent = VerificationAgent.__new__(VerificationAgent)
    finding = {
        "verification_status": "confirmed",
        "vulnerability_type": "path_traversal",
        "file_path": "app.py",
        "line_start": 10,
        "sandbox_attempts": [],
        "verification_method": "read_file + code analysis",
        "dataflow_path": [{"source": "input", "sink": "open"}],
        "code_snippet": "open(path)",
        "ai_confidence": 0.85,
    }
    normalized = agent._normalize_verification_outcome(finding)
    assert normalized["verification_status"] == "needs_context"
    assert normalized["is_verified"] is False


def test_not_reproducible_when_no_evidence():
    """R1: 无沙箱尝试且无软证据 → needs_context（未尝试），而非 not_reproducible。"""
    agent = VerificationAgent.__new__(VerificationAgent)
    finding = {
        "verification_status": "confirmed",
        "vulnerability_type": "path_traversal",
        "file_path": "app.py",
        "line_start": 10,
        "sandbox_attempts": [],
        "verification_method": "",
        "dataflow_path": None,
        "code_snippet": "",
        "ai_confidence": 0.3,
    }
    normalized = agent._normalize_verification_outcome(finding)
    assert normalized["verification_status"] == "needs_context"
    assert normalized["is_verified"] is False


def test_static_confirmed_low_confidence_not_promoted():
    """ai_confidence < 0.75 不应升为 static_confirmed；无沙箱尝试 → needs_context。"""
    agent = VerificationAgent.__new__(VerificationAgent)
    finding = {
        "verification_status": "confirmed",
        "vulnerability_type": "xss",
        "file_path": "app.py",
        "line_start": 10,
        "sandbox_attempts": [],
        "verification_method": "read_file",
        "dataflow_path": [{"source": "input"}],
        "code_snippet": "innerHTML",
        "ai_confidence": 0.6,
    }
    normalized = agent._normalize_verification_outcome(finding)
    assert normalized["verification_status"] == "needs_context"
    assert normalized["is_verified"] is False


def test_static_confirmed_is_candidate_not_in_verified_count():
    """2026-12-30：static_confirmed 降档为静态候选（is_verified=False，不计
    verified_count）；只有默认配置可达的动态 confirmed 才计入。"""
    from app.models.agent_task import VERIFIED_COUNT_STATUSES

    agent = VerificationAgent.__new__(VerificationAgent)
    finding = {
        "verification_status": "confirmed",
        "vulnerability_type": "ssrf",
        "file_path": "app.py",
        "line_start": 10,
        "sandbox_attempts": [
            {
                "success": True,
                "exit_code": 0,
                "evidence_summary": "PoC executed in container, no confirmation marker",
                "command": "python3 /tmp/poc_0.py",
            }
        ],
        "verification_method": "code reasoning",
        "dataflow_path": [{"source": "url", "sink": "requests.get"}],
        "code_snippet": "requests.get(url)",
        "ai_confidence": 0.9,
    }
    normalized = agent._normalize_verification_outcome(finding)
    assert normalized["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert normalized["is_verified"] is False
    assert normalized["verification_status"] not in VERIFIED_COUNT_STATUSES


# P0 信任边界：测试服务端登记的合成 nonce（仅服务端模板/历史加载路径登记）
from app.services.agent.agents.verification import _register_server_template_nonce as _reg_server_nonce
_reg_server_nonce("1671486ae81a43f2ae2da86ab90e8981", "SQL_POC_1671486ae81a43f2ae2da86ab90e8981", "target_causal")
