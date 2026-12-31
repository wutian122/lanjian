"""覆盖率不再作为任务完成强制门禁的回归测试。

覆盖率统计仍产出（metadata.coverage_info 仅作参考），但覆盖率未达标时：
- finish 不被拦截、不触发补漏重试；
- metadata.coverage_bypassed 保持 False（agent_tasks 据此落 COMPLETED，
  而非 COMPLETED_WITH_GAPS）；
- 不记录 coverage_gate observation。
"""
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services.agent.agents.orchestrator import OrchestratorAgent


def _make_run_orch(monkeypatch, *, seed_findings=None):
    """构造可跑 run() 的 orchestrator；LLM 首轮即返回 finish。"""
    service = SimpleNamespace(backend_capabilities=None)
    emitter = MagicMock()
    emitter.emit = AsyncMock()
    agent = OrchestratorAgent(llm_service=service, tools={}, event_emitter=emitter)

    monkeypatch.setattr(agent, "_register_to_registry", lambda task=None: None)
    monkeypatch.setattr(agent, "_maybe_pause", AsyncMock())
    monkeypatch.setattr(agent, "emit_thinking", AsyncMock())
    monkeypatch.setattr(agent, "check_messages", lambda: [])
    monkeypatch.setattr(agent, "_check_token_budget_exceeded", lambda: False)
    monkeypatch.setattr(agent, "_summarize_findings", MagicMock(return_value="summary"))

    async def fake_prescan():
        if seed_findings:
            agent._all_findings.extend(seed_findings)
            # 验证门禁已调度且 finding 有沙箱证据，避免非覆盖率门禁干扰本轮验证
            agent._dispatched_tasks["verification"] = 1
        return {"findings": [], "hot_files": [], "scan_success": False}

    monkeypatch.setattr(agent, "_run_semgrep_prescan", AsyncMock(side_effect=fake_prescan))

    stream_calls: list[int] = []

    def _tool_call(name, arguments="{}"):
        return {"id": f"call_{name}", "name": name, "arguments": arguments}

    async def fake_stream(messages, temperature=None, tools=None, **kwargs):
        idx = len(stream_calls)
        stream_calls.append(idx)
        agent._last_tool_calls = [_tool_call("finish", "{}")]
        return "", 11

    monkeypatch.setattr(agent, "stream_llm_call", AsyncMock(side_effect=fake_stream))
    return agent, stream_calls


@pytest.mark.asyncio
async def test_finish_with_insufficient_coverage_no_findings_not_blocked(monkeypatch):
    """0 发现、覆盖率 0/10 未达标：首轮 finish 直接收尾，不被拦截重试。"""
    agent, stream_calls = _make_run_orch(monkeypatch)

    result = await agent.run({"project_info": {}, "config": {}})

    assert result.success, f"覆盖率不足不得拦截 finish: {result.error}"
    assert len(stream_calls) == 1, "覆盖率不足不得触发补漏重试（应首轮 finish 即收尾）"
    meta = result.metadata or {}
    assert meta.get("coverage_bypassed") is False, "不得因覆盖率不足置 coverage_bypassed"
    info = meta.get("coverage_info") or {}
    assert info.get("reason") == "coverage_reference"
    assert info.get("covered_count") == 0
    gates = {o.get("gate") for o in result.data.get("observations", [])}
    assert "coverage_gate" not in gates


@pytest.mark.asyncio
async def test_finish_with_insufficient_coverage_and_findings_not_blocked(monkeypatch):
    """有已沙箱确认发现但覆盖率未满 10/10：首轮 finish 直接收尾，不被拦截重试。"""
    finding = {
        "title": "SQL 注入",
        "description": "用户输入拼接 SQL",
        "file_path": "app/db.py",
        "line_start": 10,
        "severity": "high",
        "vulnerability_type": "sql_injection",
        "confidence": 0.9,
        "verification_status": "confirmed",
        "is_verified": True,
        "sandbox_attempts": [{"success": True, "exit_code": 0}],
    }
    agent, stream_calls = _make_run_orch(monkeypatch, seed_findings=[finding])

    result = await agent.run({"project_info": {}, "config": {}})

    assert result.success, f"覆盖率不足不得拦截 finish: {result.error}"
    assert len(stream_calls) == 1, "覆盖率不足不得触发补漏重试"
    meta = result.metadata or {}
    assert meta.get("coverage_bypassed") is False, "不得因覆盖率不足置 coverage_bypassed"
    info = meta.get("coverage_info") or {}
    assert info.get("reason") == "coverage_reference"
    assert info.get("total_dimensions") == 10
    assert info.get("covered_count", 10) < 10, "覆盖率统计仅作参考，未满 10/10 仍正常完成"
    assert len(result.data.get("findings", [])) == 1
    gates = {o.get("gate") for o in result.data.get("observations", [])}
    assert "coverage_gate" not in gates
