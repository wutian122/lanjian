"""vfix5 回归：8b0a97f1 / 77d3200c 两轮生产复测 F2/F4 实盘样本分类固化。

数据来源（7.87 只读取证）：
- 8b0a97f1-017a-4649-a928-38f6b3de9ec1（vfix4 前一代镜像 410ce2403871）：
  19 条 degenerate_samples（Verification 13 / Analysis 5 / Recon 1），均 F2；
- 77d3200c-7942-4c2b-9f5b-cbc60f5837b0（最终 vfix4 镜像 1651dd194e0b）：
  44 条 degenerate_samples（Verification 38 / Analysis 4 / Recon 2），
  41 条 F2 + 3 条 F4；event warning 48 = 44 崩坏 + 2 强制干预 + 1 空响应救援 + 1 轮次耗尽。
- 回放分类：全部为结构化/散文共享片段误报（Java 重载同体、双分支同 throw、
  多 Action 块共用模板/路径前缀、JSON 字段/统计尾段、引用代码片段、F4 数据/代码窗）；
  修复后 8b0a 19→3、77d3 44→4（残留为低置信度语义复述且 vfix5b 阻塞1 收紧
  「同物理行 method/数字规则须跨行不同内容」后无法安全豁免的样本：保留 F2
  作为真循环安全护栏）。

契约：
- 除残留语义复述样本外，其余实盘样本修复后必须不再判 f2/f4（None）；
- 残留样本必须仍判 F2（防豁免过宽漏真循环）；
- d3 真循环 7 样本仍判 F2（既有 test_f2_structured_benign 守门）。
"""
import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.services.agent.agents.orchestrator import OrchestratorAgent

FIXTURE_DIR = Path(__file__).parent / "fixtures"
SAMPLE_8B0A = FIXTURE_DIR / "vfix5_8b0a_degenerate_samples.jsonl"
SAMPLE_77D3 = FIXTURE_DIR / "vfix5_77d3_degenerate_samples.jsonl"

# 修复后仍保留 F2 的低置信度自然复述样本索引（实盘统计 + vfix5b 阻塞1收紧）
# 8b0a 12: 同物理段落内数字索引枚举（数字逗号规则现须跨行不同内容）
# 77d3 1/39: 同物理段落内方法调用签名复述（method 规则现须跨行不同内容）
RESIDUAL_8B0A = {8, 12, 15}
RESIDUAL_77D3 = {1, 20, 31, 39}


def _rows(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _detect(text: str):
    agent = OrchestratorAgent.__new__(OrchestratorAgent)
    agent.config = MagicMock()
    agent.config.name = "Test"
    agent.config.agent_type = MagicMock(value="orchestrator")
    agent._deg_last_loop_check = 0
    return agent._detect_output_degeneracy(text)


class TestVfix5LiveSampleClassification:
    def test_8b0a19_all_samples_replayed(self):
        rows = _rows(SAMPLE_8B0A)
        assert len(rows) == 19
        assert all(r["degeneracy"] == "F2" for r in rows)
        flagged = []
        for idx, r in enumerate(rows):
            res = _detect(r["tail"])
            if res is not None:
                flagged.append((idx, r["agent"], res))
        expected = [(idx, rows[idx]["agent"], "F2") for idx in sorted(RESIDUAL_8B0A)]
        assert flagged == expected, f"8b0a 样本分类回退: {flagged}"

    def test_77d3_44_all_samples_replayed(self):
        rows = _rows(SAMPLE_77D3)
        assert len(rows) == 44
        from collections import Counter
        assert Counter(r["degeneracy"] for r in rows) == {"F2": 41, "F4": 3}
        assert Counter(r["agent"] for r in rows) == {
            "Verification": 38, "Analysis": 4, "Recon": 2,
        }
        flagged = []
        for idx, r in enumerate(rows):
            res = _detect(r["tail"])
            if res is not None:
                flagged.append((idx, r["agent"], res))
        expected = [(idx, rows[idx]["agent"], "F2") for idx in sorted(RESIDUAL_77D3)]
        assert flagged == expected, f"77d3 样本分类回退: {flagged}"

    def test_77d3_f4_live_samples_not_flagged_anymore(self):
        """F4 实盘 3 样本（2/40/41）：数据/代码窗口 + ASCII 逗号/转义换行修正后 None。"""
        rows = _rows(SAMPLE_77D3)
        for idx in (2, 40, 41):
            assert rows[idx]["degeneracy"] == "F4"
            assert _detect(rows[idx]["tail"]) is None


class TestVfix5StructuralFixCases:
    def test_inline_action_multi_block_not_flagged(self):
        """Thought 与 Action 同行（句读直连）+ 多 action 参数不同 → 结构多动作豁免。"""
        text = (
            "Let me read lines 620-700.Action: read_file\n"
            '{"file_path": "java/org/apache/catalina/manager/ManagerServlet.java", '
            '"start_line": 620, "end_line": 700}\n\n'
            'Action: read_file\n{"file_path": "java/org/apache/catalina/manager/'
            'ManagerServlet.java", "start_line": 100, "end_line": 200}\n'
            'Action: read_file\n{"file_path": "java/org/apache/catalina/manager/'
            'ManagerServlet.java'
        )
        assert _detect(text) is None

    def test_escaped_json_java_overloads_not_flagged(self):
        """JSON 转义代码串内 Java 重载方法同体共享后缀 → 代码上下文豁免。"""
        line = (
            'Action Input: {"command": "python3 - <<\'PY\'\\n'
            'class H {\\n'
            'public InputSource resolveEntity(String p,String s) throws SAXException '
            '{return r.resolveEntity(p,s);}\\n'
            'public InputSource resolveEntity(String n,String p,String b,String s) '
            'throws SAXException {return r.resolveEntity(n,p,b,s);}\\n'
            '}\\nPY"}'
        )
        assert _detect(line) is None

    def test_two_finding_lines_shared_stats_suffix_not_flagged(self):
        text = (
            "Finding C: HTMLManagerServlet upload filename path traversal "
            "(line 229-244), severity medium, confidence 0.2, needs_verification true.\n"
            "Finding D: SSIInclude path traversal (line 50-53), severity medium, "
            "confidence 0.2, needs_verification true.\n"
            "\nAlso maybe SS"
        )
        assert _detect(text) is None

    def test_f4_escaped_command_payload_not_flagged(self):
        """JSON Action 参数（字面 \\n + 逗号密集代码）窗口不得判 F4 标点漂移。"""
        payload = (
            "Let me write a self-contained script that embeds facts.\n"
            'Action: sandbox_exec\n'
            'Action Input: {"command": "python3 - <<\'PYEOF\'\\n'
            "import xml.etree.ElementTree as ET\\n"
            "xml = '''<web-app>\\n"
            "<servlet-mapping><servlet-name>Manager</servlet-name>"
            "<url-pattern>/text/*</url-pattern></servlet-mapping>\\n"
            "<servlet-mapping><servlet-name>Status</servlet-name>"
            "<url-pattern>/status/*</url-pattern></servlet-mapping>\\n"
            "PYEOF\"}"
        )
        # 补足总长 ≥800（F4 门禁，唯一递增编号防 F2）：尾窗为 JSON 命令负载
        prefix = "".join(
            f"第{i:04d}项检查完成，记录编号 {i}；\n" for i in range(40)
        )
        text = prefix + payload
        assert len(text) >= 800
        assert _detect(text) is None

    def test_real_f2_loops_still_flagged_after_exemptions(self):
        """对照：长连续重复（同一 Action 块反复 / 散文整句循环）仍判 F2。"""
        block = '\nAction: sandbox_exec\nAction Input: {"command": "ls -la /workspace/src", "timeout": 30}\n'
        text = "前缀文本。" + block * 4
        assert _detect(text) == "F2"
        line = "this sentence repeats every single line.\n"
        assert _detect(line * 20) == "F2"


class TestBlocker1SameLineTrueLoopsStillFlagged:
    """审查阻塞1：同逻辑行/同物理行逐字重复 3/5 次不得借 2c 规则放过。"""

    PAD = "前置正常审计说明文字，用于补足检测长度门槛。" * 4

    @pytest.mark.parametrize("n", [3, 5])
    def test_fenced_code_same_line_repeated_still_f2(self, n):
        text = (
            self.PAD
            + "\n```java\n"
            + ("    return r.resolveEntity(p, s);\n" * n)
            + "```"
        )
        assert len(text) >= 120
        assert _detect(text) == "F2"

    @pytest.mark.parametrize("n", [3, 5])
    def test_json_escaped_code_same_line_repeated_still_f2(self, n):
        # 字面 \n 转义（r-string）在 JSON 代码串中重复同一逻辑行
        text = (
            self.PAD
            + '\nAction Input: {"command": "python3 - <<\'PY\'\\n'
            + (r"return r.resolveEntity(p, s);\n" * n)
            + 'PY"}'
        )
        assert len(text) >= 120
        assert _detect(text) == "F2"

    @pytest.mark.parametrize("n", [3, 5])
    def test_int_comma_statement_repeated_still_f2(self, n):
        text = self.PAD + "\n" + ("int x = 1, y = 2, z = 3;\n" * n)
        assert len(text) >= 120
        assert _detect(text) == "F2"

    def test_int_comma_statement_same_line_repeated_5_still_f2(self):
        text = self.PAD + (" int x = 1, y = 2, z = 3;" * 5)
        assert len(text) >= 120
        assert _detect(text) == "F2"

    @pytest.mark.parametrize("n", [3, 10])
    def test_prose_digit_comma_sentence_repeated_still_f2(self, n):
        # 重复单元长度 >=25（F2 的 loop_min），三连/十连均必须 F2
        text = self.PAD + "\n" + (
            "步骤 step 1, 2, 3 重复校验说明，请勿重复执行该步骤。\n" * n
        )
        assert len(text) >= 120
        assert _detect(text) == "F2"

    def test_cross_line_structured_benign_still_exempt(self):
        """阻塞1对照：跨行不同内容仍保留合法豁免（方法签名/统计尾段）。"""
        text = (
            "Finding C: path traversal (line 229-244), severity medium, "
            "confidence 0.2, needs_verification true.\n"
            "Finding D: path traversal (line 50-53), severity medium, "
            "confidence 0.2, needs_verification true.\n"
        )
        assert _detect(text) is None
        text2 = (
            "Let me verify: In Xerces SAXParserImpl / "
            "AbstractSAXParser.parse(InputSource, DefaultHandler): call\n"
            "Yes, AbstractSAXParser.parse(InputSource, DefaultHandler) does set\n"
        )
        assert _detect(text2) is None


class TestBlocker2LongTextScanPerformance:
    """审查阻塞2：长文本检测不得全文重复扫描阻塞事件循环。"""

    @staticmethod
    def _clean_prefix(n: int) -> str:
        out = []
        i = 0
        size = 0
        while size < n:
            line = (
                f"第{i:05d}项正常审计说明：检查输入校验逻辑与调用链上下文记录，"
                f"未发现异常。\n"
            )
            out.append(line)
            size += len(line)
            i += 1
        return "".join(out)[:n]

    def test_long_30k_text_with_action_and_code_repeat_is_fast_and_f2(self):
        tail = (
            '\nAction: read_file\nAction Input: {"file_path": "src/a.py"}\n'
            "```java\n"
            + "return r.resolveEntity(p, s);\n" * 5
            + "```"
        )
        text = self._clean_prefix(30000 - len(tail)) + tail
        assert len(text) >= 30000
        agent = OrchestratorAgent.__new__(OrchestratorAgent)
        agent._deg_last_loop_check = 0
        start = time.perf_counter()
        res = agent._detect_output_degeneracy(text)
        elapsed = time.perf_counter() - start
        assert res == "F2"
        assert elapsed < 0.2, f"30k 文本检测耗时 {elapsed:.3f}s 超过 0.2s"

    def test_long_90k_clean_text_is_fast_and_none(self):
        text = self._clean_prefix(90000)
        agent = OrchestratorAgent.__new__(OrchestratorAgent)
        agent._deg_last_loop_check = 0
        start = time.perf_counter()
        res = agent._detect_output_degeneracy(text)
        elapsed = time.perf_counter() - start
        assert res is None
        assert elapsed < 0.2, f"90k 文本检测耗时 {elapsed:.3f}s 超过 0.2s"
