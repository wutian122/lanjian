"""vfix3 回归：F2 结构性误报豁免 + 压缩保留 findings + 退化 nudge。

数据来源：2026-12-30 d3aedc45 任务的 37 条 F2 崩坏样本（`fixtures/d3_degenerate_samples.jsonl`）。
其中 30 条是结构性误报（多 Action 协议头参数不同 / JSON/代码字面量 / 路径列表），
7 条（样本 26-31,35 中的压缩丢 findings 后真重复）仍应判 F2。
"""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.services.agent.agents.orchestrator import OrchestratorAgent
from app.services.llm.memory_compressor import MemoryCompressor

FIXTURE = Path(__file__).parent / "fixtures" / "d3_degenerate_samples.jsonl"
RECON_FIXTURE = (
    Path(__file__).parent / "fixtures" / "recon_f2_structured_samples.jsonl"
)


def _load_samples():
    return [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines() if line.strip()]


def _load_recon_samples():
    return [
        json.loads(line)
        for line in RECON_FIXTURE.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _make_agent():
    agent = OrchestratorAgent.__new__(OrchestratorAgent)
    agent.config = MagicMock()
    agent.config.name = "Test"
    agent.config.agent_type = MagicMock(value="orchestrator")
    agent._deg_last_loop_check = 0
    return agent


_BENIGN_IDS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
               20, 21, 22, 23, 24, 25, 32, 33, 34, 36]
_REAL_LOOP_IDS = [26, 27, 28, 29, 30, 31, 35]


class TestF2StructuralBenign:
    def test_d3_structural_samples_not_flagged(self):
        rows = _load_samples()
        assert len(rows) == 37
        bad = []
        for idx in _BENIGN_IDS:
            agent = _make_agent()
            res = agent._detect_output_degeneracy(rows[idx].get("tail") or "")
            if res is not None:
                bad.append((idx, rows[idx].get("agent"), res))
        assert bad == [], f"结构化合法输出仍被 F2 误杀: {bad}"

    def test_d3_real_loop_samples_still_flagged(self):
        rows = _load_samples()
        missing = []
        for idx in _REAL_LOOP_IDS:
            agent = _make_agent()
            res = agent._detect_output_degeneracy(rows[idx].get("tail") or "")
            if res != "F2":
                missing.append((idx, rows[idx].get("agent"), res))
        assert missing == [], f"真循环样本漏检: {missing}"

    def test_recon_entry_points_list_shared_suffix_not_flagged(self):
        """vfix4：Recon 多行 JSON 列表条目共享长参数/后缀跨行偏移 → None。"""
        rows = _load_recon_samples()
        assert len(rows) == 2
        bad = []
        for row in rows:
            agent = _make_agent()
            res = agent._detect_output_degeneracy(row.get("tail") or "")
            if res is not None:
                bad.append((row.get("task_id"), res))
        assert bad == [], f"Recon 结构化列表样本仍被 F2 误杀: {bad}"

    def test_multi_action_different_args_not_flagged(self):
        agent = _make_agent()
        text = (
            "Let me read files in parallel.Thought: 读取多个文件确认代码。\n"
            'Action: read_file\nAction Input: {"file_path": "java/org/apache/catalina/ssi/SSIExec.java", "start_line": 60, "end_line": 110}\n\n'
            'Action: read_file\nAction Input: {"file_path": "java/org/apache/catalina/ssi/SSIMediator.java", "start_line": 1, "end_line": 80}\n'
        )
        assert agent._detect_output_degeneracy(text) is None

    def test_same_complete_action_repeated_still_flagged(self):
        agent = _make_agent()
        block = ('\nAction: sandbox_exec\nAction Input: {"command": "ls -la /workspace/src", "timeout": 30}\n')
        text = "前缀文本。" + block + block + block + block
        assert agent._detect_output_degeneracy(text) == "F2"

    def test_json_findings_list_template_not_flagged(self):
        agent = _make_agent()
        text = json.dumps({
            "findings": [
                {"type": "other", "file_path": "java/org/apache/catalina/servlets/DefaultServlet.java", "line_start": 705, "title": "A"},
                {"type": "other", "file_path": "java/org/apache/catalina/manager/HTMLManagerServlet.java", "line_start": 244, "title": "B"},
                {"type": "other", "file_path": "java/org/apache/catalina/ssi/SSIInclude.java", "line_start": 52, "title": "C"},
                {"type": "other", "file_path": "java/jakarta/el/ELProcessor.java", "line_start": 79, "title": "D"},
            ]
        }, ensure_ascii=False)
        assert agent._detect_output_degeneracy(text) is None

    def test_code_snippet_repeated_line_prefix_not_flagged(self):
        agent = _make_agent()
        text = json.dumps({
            "code_snippet": (
                "if (filename.lastIndexOf('\\\\') >= 0) {\n"
                "    filename = filename.substring(filename.lastIndexOf('\\\\') + 1);\n"
                "}\n"
                "if (filename.lastIndexOf('/') >= 0) {\n"
                "    filename = filename.substring(filename.lastIndexOf('/') + 1);\n"
                "}"
            )
        }, ensure_ascii=False)
        assert agent._detect_output_degeneracy(text) is None

    def test_degenerate_nudge_distinct(self):
        agent = _make_agent()
        agent._last_empty_kind = "degenerate"
        nudge = agent._empty_response_nudge(tool_hint="或调用 submit_findings 提交报告")
        assert "重复检测丢弃" in nudge
        assert "禁止同轮并行多个 Action" in nudge
        assert "submit_findings" in nudge


class TestMemoryCompressorPinsFindings:
    def test_original_findings_message_survives_compression(self):
        findings_msg = {
            "role": "user",
            "content": json.dumps({
                "task": "verify findings",
                "findings": [
                    {"id": "T-001", "file_path": "java/org/apache/catalina/ssi/SSIExec.java",
                     "vulnerability_type": "command_injection", "title": "SSI exec"},
                    {"id": "T-002", "file_path": "java/org/apache/catalina/servlets/DefaultServlet.java",
                     "vulnerability_type": "other", "title": "XSLT"},
                ],
            }, ensure_ascii=False),
        }
        messages = [{"role": "system", "content": "sys"}]
        messages.append(findings_msg)
        for i in range(60):
            messages.append({"role": "assistant", "content": ("assistant fill text " * 40) + str(i)})
            messages.append({"role": "user", "content": ("observation fill text " * 40) + str(i)})

        comp = MemoryCompressor(max_total_tokens=500, min_recent_messages=8)
        out = comp.compress_history(messages)
        assert out[0]["role"] == "system"
        pinned = [m for m in out if m.get("role") == "user" and "T-001" in str(m.get("content"))]
        assert pinned, "原始 findings 消息被压缩丢失"
        assert "SSIExec.java" in pinned[0]["content"]
        assert "DefaultServlet.java" in pinned[0]["content"]
        # 原始消息对象原样保留（不是被摘要)
        assert pinned[0]["content"] == findings_msg["content"]


class TestVerificationOwnCompressionPinsFindings:
    def test_verification_compress_history_keeps_initial_findings(self):
        """vfix3.1：Verification 自身 _compress_history_if_needed 不得压丢初始 findings。"""
        from app.services.agent.agents.verification import VerificationAgent

        findings_text = json.dumps({
            "findings": [
                {"id": "V-001", "file_path": "java/org/apache/catalina/ssi/SSIExec.java",
                 "vulnerability_type": "command_injection", "title": "SSI exec"},
                {"id": "V-002", "file_path": "java/org/apache/catalina/servlets/DefaultServlet.java",
                 "vulnerability_type": "other", "title": "XSLT"},
            ]
        }, ensure_ascii=False)
        history = [{"role": "system", "content": "sys"}, {"role": "user", "content": findings_text}]
        for i in range(60):
            history.append({"role": "assistant", "content": ("verify fill " * 30) + str(i)})
            history.append({"role": "user", "content": ("observation fill " * 30) + str(i)})

        agent = VerificationAgent.__new__(VerificationAgent)
        agent._conversation_history = history
        agent._compress_history_if_needed()
        out = agent._conversation_history
        assert out[0]["role"] == "system"
        assert any(m.get("role") == "user" and m.get("content") == findings_text for m in out)
        assert any("[会话压缩]" in str(m.get("content") or "") for m in out)

    def test_short_identical_action_block_still_flagged(self):
        """短完整 Action 块重复（cont<72）必须仍判 F2，不被结构豁免误放。"""
        agent = _make_agent()
        block = '\nAction: read_file\nAction Input: {"file_path": "a.py"}\n'
        assert len(block) < 72
        text = "前缀文本。" + block + block + block
        assert agent._detect_output_degeneracy(text) == "F2"

    def test_recon_json_field_suffix_shared_from_comma_not_flagged(self):
        """8b0a97f1 Recon 实盘样本：不同 JSON 对象从字段尾逗号起共享长后缀，
        不得判 F2（结构豁免须覆盖 `,\\n  \"file_path\": ...` 形态）。"""
        fixture = Path(__file__).parent / "fixtures" / "recon_f2_field_suffix.jsonl"
        row = json.loads(fixture.read_text(encoding="utf-8").strip())
        agent = _make_agent()
        assert agent._detect_output_degeneracy(row["tail"]) is None
