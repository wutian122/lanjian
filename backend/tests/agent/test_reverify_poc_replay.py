"""#2 修复回归测试：reverify 重放真实沙箱证据，PoC 崩溃不得误降级。

E2E 实证：SQLi finding 审计期已被确定性沙箱实证 confirmed（sandbox_attempts 有
exit=0 + VULNERABILITY_CONFIRMED 铁证），但 poc_code 存的是 LLM 输出的 URL payload
（"/login?username=admin' --..."），reverify 把它 base64 成 __poc.py 用 python3 执行
→ SyntaxError exit=2 → confirmed 被误降 not_reproducible，前端"已验证"归零。

本测试锁定修复语义（2026-12-31 reverify 防污染）：
1. 优先重放审计期最后一次成功 attempt 的真实 command（保留既有成功结果回退）；
2. poc_code 不可执行且无历史成功 attempt → 400，状态不变；
3. PoC 自身崩溃（poc_error）→ 保持 needs_context，绝不判 not_reproducible；
4. 新结论仅由本次新 attempt 推导：旧 attempts/旧 verification_status/旧
   precondition_gate 不继承为新确认证据（旧 confirmed 不污染新结果）；
5. 静态模板重跑不得把静态候选/FP 升级 confirmed（static_evidence → 候选降档）；
6. 只有 replay_source_attempt 自身可证为服务端确定性模板时才刷新 nonce/proof，
   旧/LLM attempt 与旧固定 token 不做任何 wash（不跨 attempt 借用元数据）。
"""
import asyncio
import re
from unittest.mock import MagicMock, patch

import pytest

from app.api.v1.endpoints.agent_tasks import reverify_finding
from app.models.agent_task import (
    AgentFinding,
    AgentTask,
    AgentTaskStatus,
    VerificationStatus,
    finding_counts_as_verified,
)
from app.models.project import Project

TASK_ID = "t-1"
PROJ_ID = "p-1"
FIND_ID = "f-1"


class FakeDB:
    def __init__(self, task, project, finding):
        self._task = task
        self._project = project
        self._finding = finding
        self.committed = False
        self.commit_count = 0
        # P10-T4：reverify 后须重算计数器，记录查询次数（固定 5 条）
        self.counter_query_count = 0
        self._query_index = 0

    async def get(self, model, ident):
        return {
            AgentTask: self._task,
            Project: self._project,
            AgentFinding: self._finding,
        }[model]

    async def commit(self):
        self.committed = True
        self.commit_count += 1

    async def rollback(self):
        pass

    async def execute(self, stmt):
        """按 _recalc_task_counters_from_db 的固定调用顺序返回结果，
        值由 finding 当前状态推导（与生产口径一致）。"""
        idx = self._query_index
        self._query_index += 1
        self.counter_query_count += 1
        f = self._finding
        result = MagicMock()
        if idx == 0:  # severity GROUP BY
            result.all.return_value = [(f.severity, 1)]
        elif idx == 1:  # files distinct
            result.scalar.return_value = 1
        elif idx == 2:  # verified_count（新口径）
            result.scalar.return_value = 1 if finding_counts_as_verified(f) else 0
        elif idx == 3:  # static_confirmed_count
            result.scalar.return_value = (
                1
                if f.verification_status == VerificationStatus.STATIC_CONFIRMED
                and f.is_verified
                else 0
            )
        else:  # false_positive_count
            result.scalar.return_value = (
                1 if f.verification_status == VerificationStatus.FALSE_POSITIVE else 0
            )
        return result


class FakeSandboxManager:
    is_available = True
    result = {"success": True, "exit_code": 0, "stdout": "VULNERABILITY_CONFIRMED\n", "stderr": ""}

    def __init__(self):
        self.last_poc_code = None

    async def initialize(self):
        pass

    async def execute_poc(self, poc_code, host_project_dir, timeout=60):
        self.last_poc_code = poc_code
        result = self.result
        if callable(result):
            result = result(poc_code)
        return result


def _fresh_dynamic_result(poc_code: str) -> dict:
    """模拟确定性模板真实执行：输出里带本次命令中的随机 nonce 派生 proof token."""
    m = re.search(r"NONCE\s*=\s*['\"]([0-9a-f]+)['\"]", poc_code)
    nonce = m.group(1) if m else ""
    prefix = "SQL_POC_"
    pm = re.search(r"(SQL_POC_|CMD_POC_|XSS_POC_|TRAVERSAL_POC_|DESER_POC_|EXPR_POC_)", poc_code)
    if pm:
        prefix = pm.group(1)
    return {
        "success": True,
        "exit_code": 0,
        "stdout": f"VULNERABILITY_CONFIRMED: sql injection reproduced (proof={prefix}{nonce})\n",
        "stderr": "",
    }


OLD_NONCE = "a" * 32
OLD_PROOF_PREFIX = "SQL_POC_"


def _server_template_attempt(nonce: str = OLD_NONCE, finding_id: str = FIND_ID) -> dict:
    """用 verification.py 服务端模板生成器构造合法确定性模板 attempt。"""
    import app.services.agent.agents.verification as _vmod
    from app.services.agent.agents.verification import VerificationAgent

    agent = VerificationAgent.__new__(VerificationAgent)
    f = {
        "_sandbox_finding_id": finding_id,
        "vulnerability_type": "sql_injection",
        "file_path": "app/db.py",
        "line_start": 42,
        "title": "SQL 注入",
    }
    orig_uuid4 = _vmod.uuid4

    class _FixedUuid4:
        def __init__(self, hex_value: str):
            self.hex = hex_value

        def __str__(self) -> str:
            return self.hex

    _vmod.uuid4 = lambda: _FixedUuid4(nonce)
    try:
        cmd = agent._build_sandbox_commands([f])[0]
    finally:
        _vmod.uuid4 = orig_uuid4
    return {
        "tool": "sandbox_exec",
        "success": True,
        "exit_code": 0,
        "command": cmd["command"],
        "evidence_summary": (
            f"VULNERABILITY_CONFIRMED: sql injection proof_token={cmd['proof_token']}"
        ),
        "expected_nonce": cmd["expected_nonce"],
        "proof_token": cmd["proof_token"],
        "template_kind": cmd["template_kind"],
        "evidence_level": "target_causal_confirmed",
        "finding_id": finding_id,
    }


@pytest.fixture
def base_setup():
    task = AgentTask(id=TASK_ID, project_id=PROJ_ID, status=AgentTaskStatus.COMPLETED_WITH_GAPS)
    project = Project(id=PROJ_ID, source_type="zip")
    return task, project


def make_finding(**overrides):
    kwargs = {
        "id": FIND_ID,
        "task_id": TASK_ID,
        "vulnerability_type": "sql_injection",
        "severity": "high",
        "title": "SQL 注入",
        "file_path": "app/db.py",
        "line_start": 42,
        "line_end": 42,
        "has_poc": True,
        "poc_code": "/login?username=admin' --&password=anything",
        "sandbox_attempts": [_server_template_attempt()],
        "verification_status": VerificationStatus.CONFIRMED,
        "is_verified": True,
    }
    kwargs.update(overrides)
    return AgentFinding(**kwargs)


async def _run(base_setup, finding, fake_mgr):
    task, project = base_setup
    db = FakeDB(task, project, finding)
    with patch("app.api.v1.endpoints.agent_tasks.assert_can_access_project"), \
         patch("app.services.agent.tools.sandbox_tool.SandboxManager", return_value=fake_mgr), \
         patch("app.api.v1.endpoints.agent_tasks.os.path.isdir", return_value=True):
        result = await reverify_finding(TASK_ID, FIND_ID, db=db, current_user=None)
    return result, db


def test_replays_last_successful_attempt_command(base_setup):
    finding = make_finding()  # poc_code 是 URL，但历史有成功 attempt
    mgr = FakeSandboxManager()
    mgr.result = _fresh_dynamic_result
    result, db_seen = asyncio.run(_run(base_setup, finding, mgr))
    # 重放的是历史真实命令模板（NONCE 刷新为新随机值，不是 URL poc_code）
    assert "VULNERABILITY_CONFIRMED" in mgr.last_poc_code
    assert re.search(r"NONCE\s*=\s*['\"][0-9a-f]{32}['\"]", mgr.last_poc_code)
    assert OLD_NONCE not in mgr.last_poc_code
    assert result["verification_status"] == VerificationStatus.CONFIRMED
    assert finding.verification_status == VerificationStatus.CONFIRMED
    assert len(finding.sandbox_attempts) == 2  # 新 attempt 追加，历史保留供回退
    # 新 attempt 带独立随机/校验元数据（防污染，全新 nonce/proof 不沿用旧值）
    old_attempt = finding.sandbox_attempts[0]
    new_attempt = finding.sandbox_attempts[-1]
    assert new_attempt["rerun_id"]
    assert new_attempt["rerun_nonce"]
    assert new_attempt["output_sha256"]
    assert new_attempt["source"] == "manual_reverify"
    assert new_attempt["expected_nonce"] != old_attempt["expected_nonce"]
    assert new_attempt["proof_token"] == OLD_PROOF_PREFIX + new_attempt["expected_nonce"]
    assert new_attempt["proof_token"] != old_attempt["proof_token"]
    assert new_attempt["template_kind"] == "target_causal"
    assert new_attempt["evidence_level"] == "target_causal_confirmed"
    assert "rerun_id" not in old_attempt
    assert old_attempt["expected_nonce"] == OLD_NONCE
    # P10-T4：状态落库后计数器重算（5 条查询）并二次提交
    assert db_seen.counter_query_count == 5
    assert db_seen.commit_count == 2


def test_unexecutable_poc_without_history_returns_400(base_setup):
    finding = make_finding(sandbox_attempts=[])
    mgr = FakeSandboxManager()
    with pytest.raises(Exception) as e:
        asyncio.run(_run(base_setup, finding, mgr))
    # HTTPException 400：不改状态、不调沙箱
    assert getattr(e.value, "status_code", None) == 400
    assert mgr.last_poc_code is None
    assert finding.verification_status == VerificationStatus.CONFIRMED


def test_poc_error_keeps_needs_context(base_setup):
    # 合法 Python poc_code 执行时自身崩溃（Traceback）→ 不得判 not_reproducible
    finding = make_finding(
        poc_code="import nonexistent_module_xyz\n",
        sandbox_attempts=[],
        verification_status=VerificationStatus.NEEDS_CONTEXT,
        is_verified=False,
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": False,
        "exit_code": 1,
        "stdout": "",
        "stderr": "Traceback (most recent call last):\nModuleNotFoundError",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert result["verification_status"] == VerificationStatus.NEEDS_CONTEXT
    assert finding.verification_status == VerificationStatus.NEEDS_CONTEXT
    # P10-T4：即使状态保持 needs_context，计数器仍须重算
    assert _db.counter_query_count == 5
    assert _db.commit_count == 2


def test_old_confirmed_evidence_not_polluting_new_result(base_setup):
    """旧 confirmed attempts/旧 status/旧 gate 不继承：rerun 正常无证据 →
    新结论由本次新 attempt 推导为 not_reproducible，不得沿用旧 confirmed."""
    finding = make_finding(
        poc_code="print('run but no vuln marker')",
        verification_result={
            "precondition_gate": {"verdict": "conditional", "default_config_reachable": False},
            "evidence_level": "dynamic",
        },
    )
    mgr = FakeSandboxManager()
    mgr.result = {"success": True, "exit_code": 0, "stdout": "no confirmation output\n", "stderr": ""}
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert result["verification_status"] == VerificationStatus.NOT_REPRODUCIBLE
    assert finding.verification_status == VerificationStatus.NOT_REPRODUCIBLE
    assert finding.is_verified is False
    assert finding.verified_at is None
    # 旧 gate 不继承；新 evidence_level 由本次新 attempt 推导（非旧 dynamic）
    assert "precondition_gate" not in finding.verification_result
    assert finding.verification_result.get("evidence_level") == "not_reproducible"
    assert _db.counter_query_count == 5
    assert _db.commit_count == 2


def test_old_conditional_gate_not_inherited_as_new_evidence(base_setup):
    """旧条件门不再约束新结果：本次动态铁证（无新 gate）应判 confirmed，而非 conditional."""
    finding = make_finding(
        verification_status=VerificationStatus.CONDITIONAL_CONFIRMED,
        verification_result={"precondition_gate": {"verdict": "conditional"}},
    )
    mgr = FakeSandboxManager()
    mgr.result = _fresh_dynamic_result
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert result["verification_status"] == VerificationStatus.CONFIRMED
    assert finding.is_verified is True
    assert finding.verification_result.get("evidence_level") == "target_causal_confirmed"


def test_static_rerun_does_not_upgrade_static_candidate_to_confirmed(base_setup):
    """静态模板重跑（输出 STATIC_CONFIRMED）→ 仍为静态候选，不升级 confirmed."""
    static_cmd = "python3 /tmp/static_template.py"
    finding = make_finding(
        vulnerability_type="ssrf",
        verification_status=VerificationStatus.STATIC_CONFIRMED,
        is_verified=False,
        verification_result={"evidence_level": "static"},
        sandbox_attempts=[{
            "tool": "python_test",
            "success": True,
            "exit_code": 0,
            "command": static_cmd,
            "evidence_summary": "STATIC_CONFIRMED: SSRF sink present without filter",
            "static_evidence": True,
        }],
        poc_code="print('static template only')",
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": True,
        "exit_code": 0,
        "stdout": "STATIC_CONFIRMED: SSRF sink present without filter\n",
        "stderr": "",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert mgr.last_poc_code == static_cmd
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.verification_status == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False
    assert finding.sandbox_attempts[-1]["static_evidence"] is True
    assert finding.verification_result.get("evidence_level") == "static_candidate"


def test_static_rerun_does_not_upgrade_false_positive_to_confirmed(base_setup):
    """旧 FP 状态不继承，静态模板输出也不得升级 confirmed（可知为候选/非 confirmed）."""
    finding = make_finding(
        vulnerability_type="ssrf",
        verification_status=VerificationStatus.FALSE_POSITIVE,
        is_verified=False,
        verification_result={"method": "old"},
        sandbox_attempts=[],
        poc_code="print('STATIC_CONFIRMED: sink present')",
        has_poc=True,
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": True,
        "exit_code": 0,
        "stdout": "STATIC_CONFIRMED: SSRF sink present without filter\n",
        "stderr": "",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert result["verification_status"] != VerificationStatus.CONFIRMED
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.verification_status == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False


def test_legacy_self_printed_fixed_token_not_upgraded(base_setup):
    """旧 LLM 自印 VULNERABILITY_CONFIRMED/旧固定 token 无确定性模板元数据，
    重跑不做 token 洗白：P0 引擎按未验证 marker → 静态候选，不升级 confirmed."""
    legacy_cmd = "python3 -c 'print(\"VULNERABILITY_CONFIRMED: CMD_POC_OK\")'"
    finding = make_finding(
        sandbox_attempts=[{
            "tool": "python_test",
            "success": True,
            "exit_code": 0,
            "command": legacy_cmd,
            "evidence_summary": "VULNERABILITY_CONFIRMED: CMD_POC_OK",
        }],
        verification_status=VerificationStatus.CONFIRMED,
        is_verified=True,
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": True,
        "exit_code": 0,
        "stdout": "VULNERABILITY_CONFIRMED: CMD_POC_OK\n",
        "stderr": "",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert mgr.last_poc_code == legacy_cmd  # 固定 token 未被洗成随机 nonce proof
    assert result["verification_status"] != VerificationStatus.CONFIRMED
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False


def test_short_nonce_and_fixed_proof_token_not_washed(base_setup):
    """独立复核：旧 attempt 带 expected_nonce='x' + 旧常量 proof_token='CMD_POC_OK'
    时，reverify 不得洗白成 nonce 派生 proof，也不得改写 payload。"""
    bad_cmd = (
        'python3 -c \'NONCE = "x"; print("VULNERABILITY_CONFIRMED: CMD_POC_OK")\''
    )
    bad_attempt = {
        "tool": "sandbox_exec",
        "success": True,
        "exit_code": 0,
        "command": bad_cmd,
        "evidence_summary": "VULNERABILITY_CONFIRMED: CMD_POC_OK",
        "expected_nonce": "x",
        "proof_token": "CMD_POC_OK",
        "template_kind": "target_causal",
    }
    finding = make_finding(
        sandbox_attempts=[bad_attempt],
        verification_status=VerificationStatus.CONFIRMED,
        is_verified=True,
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": True,
        "exit_code": 0,
        "stdout": "VULNERABILITY_CONFIRMED: CMD_POC_OK\n",
        "stderr": "",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert mgr.last_poc_code == bad_cmd
    assert 'NONCE = "x"' in mgr.last_poc_code  # 短 nonce 未被全文替换破坏 payload
    new_attempt = finding.sandbox_attempts[-1]
    assert new_attempt["expected_nonce"] is None
    assert new_attempt["proof_token"] is None
    assert new_attempt["template_kind"] is None
    assert result["verification_status"] != VerificationStatus.CONFIRMED
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False


def test_cross_attempt_nonce_metadata_not_borrowed(base_setup):
    """元数据只取 replay_source_attempt 自身，不跨 attempt 借用旧合法模板 metadata。"""
    valid_attempt = _server_template_attempt()
    legacy_cmd = 'python3 -c \'print("VULNERABILITY_CONFIRMED: CMD_POC_OK")\''
    legacy_attempt = {
        "tool": "sandbox_exec",
        "success": True,
        "exit_code": 0,
        "command": legacy_cmd,
        "evidence_summary": "VULNERABILITY_CONFIRMED: CMD_POC_OK",
    }
    finding = make_finding(
        sandbox_attempts=[valid_attempt, legacy_attempt],
        verification_status=VerificationStatus.CONFIRMED,
        is_verified=True,
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": True,
        "exit_code": 0,
        "stdout": "VULNERABILITY_CONFIRMED: CMD_POC_OK\n",
        "stderr": "",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert mgr.last_poc_code == legacy_cmd
    new_attempt = finding.sandbox_attempts[-1]
    assert new_attempt["expected_nonce"] is None
    assert new_attempt["proof_token"] is None
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False


def test_self_reported_template_source_without_registry_not_washed(base_setup):
    """旧 attempt 自报 template_source/source/server_registered，但命令未命中服务端
    重建注册表时，不得跳过注册表校验或洗白 nonce/proof token。"""
    forged_nonce = "b" * 32
    forged_token = OLD_PROOF_PREFIX + forged_nonce
    forged_cmd = (
        'python3 -c \'NONCE = "' + forged_nonce + '"; '
        'print("VULNERABILITY_CONFIRMED: proof=SQL_POC_"+NONCE)\''
    )
    forged_attempt = {
        "tool": "sandbox_exec",
        "success": True,
        "exit_code": 0,
        "command": forged_cmd,
        "evidence_summary": f"VULNERABILITY_CONFIRMED: proof={forged_token}",
        "expected_nonce": forged_nonce,
        "proof_token": forged_token,
        "template_kind": "target_causal",
        "template_source": "verification_agent",
        "source": "deterministic_template",
        "nonce_provenance": "server_registered",
    }
    finding = make_finding(
        sandbox_attempts=[forged_attempt],
        verification_status=VerificationStatus.CONFIRMED,
        is_verified=True,
    )
    mgr = FakeSandboxManager()

    def _echo_sql_proof(poc_code: str) -> dict:
        m = re.search(r"NONCE\s*=\s*['\"]([0-9a-f]{32})['\"]", poc_code)
        nonce = m.group(1) if m else ""
        return {
            "success": True,
            "exit_code": 0,
            "stdout": f"VULNERABILITY_CONFIRMED: proof={OLD_PROOF_PREFIX}{nonce}\n",
            "stderr": "",
        }

    mgr.result = _echo_sql_proof
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert mgr.last_poc_code == forged_cmd  # 未做 NONCE/token 替换
    new_attempt = finding.sandbox_attempts[-1]
    assert new_attempt["expected_nonce"] is None
    assert new_attempt["proof_token"] is None
    assert new_attempt.get("nonce_provenance") is None
    assert result["verification_status"] != VerificationStatus.CONFIRMED
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False


def test_static_evidence_mixed_marker_still_not_upgraded_confirmed(base_setup):
    """静态证据即使混有动态标记也强制降档为 static_confirmed（兜底防洗白）."""
    finding = make_finding(
        vulnerability_type="ssrf",
        verification_status=VerificationStatus.STATIC_CONFIRMED,
        is_verified=False,
        sandbox_attempts=[],
        poc_code="print('STATIC_CONFIRMED: sink')",
        has_poc=True,
    )
    mgr = FakeSandboxManager()
    mgr.result = {
        "success": True,
        "exit_code": 0,
        "stdout": "STATIC_CONFIRMED: sink present\nVULNERABILITY_CONFIRMED: mixed\n",
        "stderr": "",
    }
    result, _db = asyncio.run(_run(base_setup, finding, mgr))
    assert result["verification_status"] == VerificationStatus.STATIC_CONFIRMED
    assert finding.is_verified is False


def test_no_poc_returns_400(base_setup):
    finding = make_finding(has_poc=False, poc_code=None, sandbox_attempts=[])
    mgr = FakeSandboxManager()
    with pytest.raises(Exception) as e:
        asyncio.run(_run(base_setup, finding, mgr))
    assert getattr(e.value, "status_code", None) == 400
    assert mgr.last_poc_code is None
