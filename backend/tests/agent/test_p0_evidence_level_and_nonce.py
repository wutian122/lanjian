"""P0（2026-12-31）沙箱验证口径改造回归测试。

覆盖：
① STATIC_CANDIDATE_ONLY / SUSPICIOUS_SINK_ONLY / NO_SINK → static_confirmed 静态候选
   （is_verified=False，verification_tier=static_candidate），不再落 not_reproducible；
   DYNAMIC_HARNESS_UNAVAILABLE / 无模板 → needs_context + skip reason。
② LLM 自写命令打印 VULNERABILITY_CONFIRMED 或旧常量 token 不得为强证据（降静态候选）；
   确定性模板每次生成运行时随机 nonce（uuid4 hex），输出含 nonce 派生 proof_token 才确认。
③ golden 8 条 expected 状态保持不变（F0/F1 conditional_confirmed、F2-F7 false_positive）。
④ Python 目标因果样本仍 confirmed；非 Python（Java）诚实候选。
⑤ XSLT/SSI 专用模板 evidence_level=harness_only，状态仍 conditional_confirmed。
⑥ 前提门读取实际部署配置（conf/server.xml 等）并记录配置快照 hash/来源。
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from app.services.agent.agents.verification import (
    EVIDENCE_LEVEL_VALUES,
    VerificationAgent,
    compute_verification_status,
)

FIXTURE = Path(__file__).parent / "fixtures" / "verification_golden_tomcat.json"


def _new_agent() -> VerificationAgent:
    agent = VerificationAgent.__new__(VerificationAgent)
    agent._sandbox_attempts = []
    agent._runtime_attempts_by_finding_id = {}
    agent._deterministic_command_meta = {}
    agent._project_root = None

    class _Cfg:
        name = "Verification"

    agent.config = _Cfg()
    return agent


def _finding(path="app/x.py", line=10, **overrides):
    f = {
        "title": "P0 finding",
        "vulnerability_type": "sql_injection",
        "file_path": path,
        "line_start": line,
        "_sandbox_finding_id": "f-p0",
    }
    f.update(overrides)
    return f


def _obs(stdout_text: str, exit_code: int = 0) -> str:
    return (
        f"沙箱执行结果\n退出码: {exit_code}\n标准输出:\n```\n"
        f"{stdout_text}\n```"
    )


def _extract_poc_source(command: str) -> str:
    start = command.find("POC_EOF'\n")
    end = command.rfind("\nPOC_EOF")
    assert start != -1 and end != -1 and end > start, command[:200]
    return command[start + len("POC_EOF'\n") : end]


def _run_template(
    tmp_path: Path, vuln_type: str, file_name: str, source_text: str,
    line: int = 3, title: str = "p0 demo",
):
    agent = _new_agent()
    cmd = agent._gen_sandbox_command(vuln_type, file_name, line, title, 0)
    assert cmd is not None, f"{vuln_type} 应生成确定性 PoC 命令"
    command = cmd["input"]["command"]
    script = _extract_poc_source(command)
    compile(script, f"<poc-{vuln_type}>", "exec")
    src_dir = tmp_path / "src"
    target = src_dir / file_name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source_text, encoding="utf-8")
    script = script.replace("/workspace/src/", src_dir.as_posix() + "/")
    poc_path = tmp_path / f"poc_{vuln_type}.py"
    poc_path.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(poc_path)],
        capture_output=True, text=True, timeout=40,
    )
    return proc, cmd


# ============ ① marker 口径 ============

@pytest.mark.parametrize(
    "marker,expected_outcome",
    [
        ("STATIC_CANDIDATE_ONLY", "static_candidate_only"),
        ("SUSPICIOUS_SINK_ONLY", "suspicious_sink_only"),
        ("NO_SINK", "no_sink"),
    ],
)
def test_static_candidate_markers_map_to_static_confirmed_candidate(marker, expected_outcome):
    agent = _new_agent()
    finding = _finding(path="app/x.py", line=10, vulnerability_type="sql_injection")
    obs = _obs(
        "Source: 100 chars loaded\n"
        f"{marker}: marker detail\n"
        "=== Verification Complete ==="
    )
    agent._record_sandbox_attempt(
        {"command": "# FINDING_ID:f-p0\npython3 /tmp/poc_0.py"}, obs,
        finding_id="f-p0",
    )
    attempt = agent._sandbox_attempts[-1]
    assert attempt["success"] is True, "success 仅表示进程执行成功"
    assert attempt["evidence_level"] == "static_candidate"
    assert attempt["verification_outcome"] == expected_outcome
    assert agent._attempt_has_vuln_evidence(attempt) is False

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "static_candidate"
    note = str(out.get("verification_note") or "")
    assert "verification_tier=static_candidate" in note
    assert f"reason={expected_outcome}" in note


def test_dynamic_harness_unavailable_goes_needs_context_with_skip_reason():
    agent = _new_agent()
    finding = _finding(path="app/x.py", line=10, vulnerability_type="xss")
    obs = _obs(
        "Source: 100 chars loaded\n"
        "DYNAMIC_HARNESS_UNAVAILABLE: no causal local harness for detected expression sink family\n"
        "=== Verification Complete ==="
    )
    agent._record_sandbox_attempt(
        {"command": "# FINDING_ID:f-p0\npython3 /tmp/poc_0.py"}, obs,
        finding_id="f-p0",
    )
    attempt = agent._sandbox_attempts[-1]
    assert attempt["evidence_level"] == "dynamic_harness_unavailable"
    assert attempt["verification_outcome"] == "dynamic_harness_unavailable"

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "needs_context"
    assert out["verification_status"] != "not_reproducible"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "dynamic_harness_unavailable"
    note = str(out.get("verification_note") or "")
    assert "dynamic_harness_unavailable" in note
    assert "sandbox_skip_reason" in note


def test_no_template_finding_marked_dynamic_harness_unavailable():
    agent = _new_agent()
    finding = _finding(sandbox_skip_reason="no_poc_template")
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "needs_context"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "dynamic_harness_unavailable"
    note = str(out.get("verification_note") or "")
    assert "sandbox_skip_reason=no_poc_template" in note


def test_target_causal_executed_without_side_effect_is_not_reproducible():
    """not_reproducible 仅用于目标因果/真实攻击 PoC 已执行但无副作用。"""
    agent = _new_agent()
    finding = _finding(path="app/x.py", line=10, vulnerability_type="sql_injection")
    obs = _obs(
        "Source: 100 chars loaded\n"
        "TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but attacker payload "
        "did not produce observable leak/tamper side effect; executed without side effect\n"
        "=== Verification Complete ==="
    )
    tc_nonce = "28187774049db8ce4dac5c7032cc102a"
    tc_token = "SQL_POC_" + tc_nonce
    # action_input 里甚至可携带伪造元数据（被服务端忽略），显式 template_meta 才是可信来源
    action_input = {
        "command": "# FINDING_ID:f-p0\npython3 /tmp/poc_0.py",
        "expected_nonce": "deadbeefdeadbeefdeadbeefdeadbeef",
        "proof_token": "SQL_POC_deadbeefdeadbeefdeadbeefdeadbeef",
        "template_kind": "target_causal",
    }
    from app.services.agent.agents.verification import _register_server_template_nonce
    _register_server_template_nonce(tc_nonce, tc_token, "target_causal")
    agent._record_sandbox_attempt(
        action_input, obs, finding_id="f-p0",
        template_meta={
            "expected_nonce": tc_nonce, "proof_token": tc_token,
            "template_kind": "target_causal",
        },
    )
    attempt = agent._sandbox_attempts[-1]
    assert attempt["expected_nonce"] == tc_nonce
    assert attempt["verification_outcome"] == "target_causal_not_reproducible"
    assert agent._attempt_has_vuln_evidence(attempt) is False
    assert attempt["verification_outcome"] == "target_causal_not_reproducible"
    assert agent._attempt_has_vuln_evidence(attempt) is False

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "not_reproducible"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "not_reproducible"


# ============ ② LLM 自印 / 旧常量 token 拒认 ============

def test_llm_printed_confirmation_and_old_constant_token_rejected():
    agent = _new_agent()
    finding = _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection")
    command = (
        "python3 -c \"print('VULNERABILITY_CONFIRMED: command executed CMD_POC_OK')\""
    )
    obs = _obs(
        "Source: 100 chars loaded\n"
        "VULNERABILITY_CONFIRMED: command executed CMD_POC_OK\n"
        "=== Verification Complete ==="
    )
    agent._record_sandbox_attempt({"command": command}, obs, finding_id="f-p0")
    attempt = agent._sandbox_attempts[-1]
    assert attempt["success"] is True, "进程执行成功 ≠ 漏洞确认"
    assert attempt["expected_nonce"] is None
    assert attempt["proof_token"] is None
    assert attempt["evidence_level"] == "static_candidate"
    assert attempt["verification_outcome"] == "unverified_marker"
    assert agent._attempt_has_vuln_evidence(attempt) is False

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "static_candidate"
    assert "reason=unverified_marker" in str(out.get("verification_note") or "")


def test_expected_nonce_with_old_constant_proof_token_rejected():
    agent = _new_agent()
    finding = _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection")
    action_input = {
        "command": "python3 -c \"print('VULNERABILITY_CONFIRMED: CMD_POC_OK')\"",
        "expected_nonce": "abcdef0123456789abcdef0123456789",
        "proof_token": "CMD_POC_OK",  # 旧常量 token，不包含 nonce → 不派生
        "template_kind": "target_causal",
    }
    obs = _obs(
        "Source: 100 chars loaded\n"
        "VULNERABILITY_CONFIRMED: command executed CMD_POC_OK\n"
        "=== Verification Complete ==="
    )
    agent._record_sandbox_attempt(action_input, obs, finding_id="f-p0")
    attempt = agent._sandbox_attempts[-1]
    assert attempt["evidence_level"] == "static_candidate"
    assert attempt["verification_outcome"] == "unverified_marker"
    assert agent._attempt_has_vuln_evidence(attempt) is False
    status, verified, notes = compute_verification_status(
        _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection"),
        [attempt],
        attempt_has_vuln_evidence_fn=agent._attempt_has_vuln_evidence,
        attempt_matches_finding_fn=agent._sandbox_attempt_matches_finding,
    )
    assert status == "static_confirmed"
    assert verified is False
    assert notes.get("verification_tier") == "static_candidate"


def test_deterministic_template_random_nonce_confirms(tmp_path):
    agent = _new_agent()
    cmd1 = agent._gen_sandbox_command("path_traversal", "app/files.py", 5, "p0 demo", 0)
    cmd2 = agent._gen_sandbox_command("path_traversal", "app/files.py", 5, "p0 demo", 0)
    n1 = cmd1["input"]["expected_nonce"]
    n2 = cmd2["input"]["expected_nonce"]
    assert n1 != n2, "每次生成的 nonce 必须运行时随机（不得固定常量）"
    assert re.fullmatch(r"[0-9a-f]{32}", n1), n1
    assert cmd1["input"]["proof_token"] == "TRAVERSAL_POC_" + n1
    assert cmd1["input"]["template_kind"] == "target_causal"

    source = (
        "import os\n"
        "def read_file(base_dir):\n"
        "    user_filename = request.args.get(\"filename\")\n"
        "    path = os.path.join(base_dir, user_filename)\n"
        "    with open(path) as f:\n"
        "        return f.read()\n"
    )
    proc, cmd = _run_template(
        tmp_path, "path_traversal", "app/files.py", source, line=5
    )
    assert proc.returncode == 0, proc.stderr
    token = cmd["input"]["proof_token"]
    assert token in proc.stdout, proc.stdout
    assert "TRAVERSAL_POC_OK" not in proc.stdout, "旧固定常量 token 不得再出现"
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout

    finding = _finding(
        path="app/files.py", line=5, vulnerability_type="path_traversal",
        title="path traversal",
    )
    agent._record_sandbox_attempt(
        cmd["input"], _obs(proc.stdout), finding_id="f-p0"
    )
    attempt = agent._sandbox_attempts[-1]
    assert attempt["expected_nonce"] == cmd["input"]["expected_nonce"]
    assert attempt["proof_token"] == token
    assert attempt["template_kind"] == "target_causal"
    assert attempt["evidence_level"] == "target_causal_confirmed"
    assert attempt["verification_outcome"] == "target_causal_confirmed"
    assert agent._attempt_has_vuln_evidence(attempt) is True

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "confirmed"
    assert out["is_verified"] is True
    assert out["evidence_level"] == "target_causal_confirmed"


def test_build_commands_registers_nonce_metadata_for_deterministic_replay(tmp_path):
    """LLM 复制确定性模板命令（仅传 command，不带元数据）仍可经模板注册表归属；
    自写命令则无法归属。"""
    agent = _new_agent()
    finding = _finding(
        path="app/files.py", line=5, vulnerability_type="path_traversal",
        title="path traversal", _sandbox_finding_id="f-reg",
    )
    commands = agent._build_sandbox_commands([finding])
    assert commands
    sc = commands[0]
    nonce = sc["expected_nonce"]
    token = sc["proof_token"]
    assert re.fullmatch(r"[0-9a-f]{32}", nonce)
    assert token == "TRAVERSAL_POC_" + nonce
    assert sc["template_kind"] == "target_causal"
    assert agent._deterministic_command_meta.get(sc["command"])
    assert agent._deterministic_command_meta.get(
        "\n".join(
            ln for ln in sc["command"].splitlines()
            if not ln.strip().startswith("# FINDING_ID:")
        )
    )

    source = (
        "import os\n"
        "def read_file(base_dir):\n"
        "    user_filename = request.args.get(\"filename\")\n"
        "    path = os.path.join(base_dir, user_filename)\n"
        "    with open(path) as f:\n"
        "        return f.read()\n"
    )
    script = _extract_poc_source(sc["command"])
    src_dir = tmp_path / "src"
    target = src_dir / "app/files.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    script = script.replace("/workspace/src/", src_dir.as_posix() + "/")
    poc_path = tmp_path / "poc_reg.py"
    poc_path.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(poc_path)], capture_output=True, text=True, timeout=40
    )
    assert proc.returncode == 0, proc.stderr
    assert token in proc.stdout

    # LLM 路径：只传 command（不带 action_input 元数据），靠注册表归属模板
    agent._record_sandbox_attempt(
        {"command": sc["command"]}, _obs(proc.stdout), finding_id="f-reg"
    )
    attempt = agent._sandbox_attempts[-1]
    assert attempt["expected_nonce"] == nonce
    assert attempt["proof_token"] == token
    assert attempt["evidence_level"] == "target_causal_confirmed"
    assert agent._attempt_has_vuln_evidence(attempt) is True


# ============ ③ golden 8 条 expected 状态不变 ============

def test_golden_tomcat_expected_statuses_and_evidence_levels():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    cases = data["cases"]
    assert len(cases) == 8
    expected_levels = {
        "F0_ssi_exec": "harness_only",
        "F1_xslt_xxe": "harness_only",
    }
    for case in cases:
        agent = _new_agent()
        finding = dict(case["finding"])
        finding["_source_text"] = case["source_text"]
        finding["_config_text"] = case["config_text"]
        finding["_related_source_text"] = case["related_source_text"]
        finding["sandbox_attempts"] = list(case["sandbox_attempts"])
        out = agent._normalize_verification_outcome(finding)
        assert out["verification_status"] == case["expected_status"], (
            case["case_id"], out["verification_status"], case["expected_status"]
        )
        expected_level = expected_levels.get(case["case_id"], "false_positive")
        assert out["evidence_level"] == expected_level, (
            case["case_id"], out.get("evidence_level"), expected_level
        )
        assert out["evidence_level"] in EVIDENCE_LEVEL_VALUES


# ============ ④ 目标因果 Python confirmed / 非 Python 诚实候选 ============

def test_java_path_traversal_honest_candidate_not_confirmed(tmp_path):
    source = (
        "import java.io.File;\n"
        "import java.io.FileInputStream;\n"
        "public class A {\n"
        "  public void read(HttpServletRequest request) throws Exception {\n"
        "    String name = request.getParameter(\"name\");\n"
        "    File f = new File(\"/base\", name);\n"
        "    new FileInputStream(f).read();\n"
        "  }\n"
        "}\n"
    )
    proc, cmd = _run_template(
        tmp_path, "path_traversal", "app/A.java", source, line=6, title="java traversal"
    )
    assert proc.returncode == 0, proc.stderr
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" not in proc.stdout, proc.stdout

    finding = _finding(
        path="app/A.java", line=6, vulnerability_type="path_traversal",
        title="java traversal",
    )
    agent = _new_agent()
    agent._record_sandbox_attempt(
        cmd["input"], _obs(proc.stdout), finding_id="f-p0"
    )
    attempt = agent._sandbox_attempts[-1]
    assert attempt["evidence_level"] == "static_candidate"
    assert attempt["verification_outcome"] == "static_candidate_only"
    assert agent._attempt_has_vuln_evidence(attempt) is False

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["verification_status"] != "not_reproducible"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "static_candidate"


# ============ ⑤ XSLT/SSI harness_only ============

def _simulate_harness_only(vuln_type, path, line, title):
    agent = _new_agent()
    cmd = agent._gen_sandbox_command(vuln_type, path, line, title, 0)
    assert cmd is not None
    inp = cmd["input"]
    nonce = inp["expected_nonce"]
    token = inp["proof_token"]
    assert re.fullmatch(r"[0-9a-f]{32}", nonce)
    assert nonce in token
    assert inp["template_kind"] == "harness_only"
    assert "LJXSL_XXE_SENTINEL_9f3c2a" not in inp["command"]
    assert "SSI_EXEC_PROOF_OK" not in inp["command"]
    assert token in inp["command"]

    obs = _obs(
        "PRECONDITION_NOT_MET_DEFAULT: non-default precondition required\n"
        f"VULNERABILITY_CONFIRMED: dedicated harness confirmed target; proof_token={token}\n"
        "=== Verification Complete ==="
    )
    finding = _finding(
        path=path, line=line, vulnerability_type=vuln_type, title=title,
        precondition_gate={
            "verdict": "conditional", "default_config_reachable": False,
            "mitigations": [], "required_preconditions": ["non-default config"],
        },
    )
    agent._record_sandbox_attempt(inp, obs, finding_id="f-p0")
    attempt = agent._sandbox_attempts[-1]
    assert attempt["evidence_level"] == "harness_only"
    assert attempt["verification_outcome"] == "harness_only_confirmed"
    assert agent._attempt_has_vuln_evidence(attempt) is True

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "conditional_confirmed"
    assert out["is_verified"] is True
    assert out["evidence_level"] == "harness_only"
    return inp


def test_xslt_special_template_is_harness_only_conditional_confirmed():
    _simulate_harness_only(
        "other",
        "java/org/apache/catalina/servlets/DefaultServlet.java",
        1820,
        "DefaultServlet 目录列表 XSLT 转换使用未加固的 TransformerFactory（DOCTYPE 未禁用）",
    )


def test_ssi_special_template_is_harness_only_conditional_confirmed():
    _simulate_harness_only(
        "command_injection",
        "java/org/apache/catalina/ssi/SSIExec.java",
        92,
        "SSI #exec cmd 指令通过 Runtime.exec 执行外部命令（受 allowExec 门控）",
    )


# ============ ⑥ 前提门读取实际部署配置 + 快照 ============

def test_gate_reads_actual_deployment_configs_and_records_snapshot(tmp_path):
    source_rel = "java/org/apache/catalina/servlets/DefaultServlet.java"
    source = (
        "protected boolean listings = false;\n"
        "protected boolean readOnly = true;\n"
        "protected String localXsltFile = null;\n"
        "TransformerFactory tFactory = TransformerFactory.newInstance();\n"
        "Transformer transformer = tFactory.newTransformer(xsltSource);\n"
    )
    target = tmp_path / source_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")

    deploy_contents = {
        "conf/web.xml": "<web-app><display-name>web-default</display-name></web-app>\n",
        "conf/server.xml": "<Server port=\"8005\"><Service name=\"Catalina\"/></Server>\n",
        "conf/context.xml": "<Context><WatchedResource>WEB-INF/web.xml</WatchedResource></Context>\n",
        "conf/tomcat-users.xml": "<tomcat-users><role rolename=\"manager-gui\"/></tomcat-users>\n",
        "webapps/manager/WEB-INF/web.xml": "<web-app><display-name>manager</display-name></web-app>\n",
    }
    for rel, content in deploy_contents.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    agent = _new_agent()
    agent._project_root = str(tmp_path)
    finding = {
        "title": "DefaultServlet 目录列表 XSLT 转换 TransformerFactory",
        "vulnerability_type": "other",
        "file_path": source_rel,
        "line_start": 1820,
    }
    gate = agent._assess_finding_gate(finding)
    assert gate["verdict"] == "conditional"
    assert gate["default_config_reachable"] is False
    assert gate["source_checked"] is True
    for rel in deploy_contents:
        assert rel in gate["config_sources"], gate["config_sources"]
        snap = {item["path"]: item for item in gate["config_snapshot"]}
        assert snap[rel]["sha256"] == hashlib.sha256(
            deploy_contents[rel].encode("utf-8")
        ).hexdigest()
        assert snap[rel]["chars"] == len(deploy_contents[rel])
    assert len(gate["config_snapshot_hash"]) == 64


def test_gate_missing_deployment_config_stays_conditional_not_invented(tmp_path):
    source_rel = "java/org/apache/catalina/servlets/DefaultServlet.java"
    source = (
        "protected boolean listings = false;\n"
        "protected boolean readOnly = true;\n"
        "protected String localXsltFile = null;\n"
        "TransformerFactory tFactory = TransformerFactory.newInstance();\n"
    )
    target = tmp_path / source_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")

    agent = _new_agent()
    agent._project_root = str(tmp_path)
    finding = {
        "title": "DefaultServlet 目录列表 XSLT 转换 TransformerFactory",
        "vulnerability_type": "other",
        "file_path": source_rel,
        "line_start": 1820,
    }
    gate = agent._assess_finding_gate(finding)
    assert gate["verdict"] == "conditional"
    assert gate["default_config_reachable"] is False
    assert gate["config_snapshot"] == []
    assert gate["config_sources"] == []
    assert gate["config_snapshot_hash"] == ""


# ============ ⑦ P0 独立审查阻塞 1：LLM 可控元数据防伪造 ============

def _server_nonce_for(label: str, prefix: str, kind: str = "target_causal"):
    """服务端登记一个测试用 nonce/proof_token（由 hash 动态派生，避免固定常量）。"""
    from app.services.agent.agents.verification import _register_server_template_nonce

    nonce = hashlib.md5(label.encode("utf-8")).hexdigest()
    token = prefix + nonce
    _register_server_template_nonce(nonce, token, kind)
    return nonce, token


def test_llm_action_input_forged_nonce_metadata_rejected():
    """LLM 在 sandbox_exec Action Input 自造/携带 expected_nonce/proof_token 并打印
    VULNERABILITY_CONFIRMED → 拒绝；即便 nonce 已在服务端注册也不得采信（非模板命令）。"""
    nonce, token = _server_nonce_for("llm-action-input-bypass", "SQL" + "_POC_")
    agent = _new_agent()
    finding = _finding(path="app/sql.py", line=10, vulnerability_type="sql_injection")
    command = (
        "python3 -c \"print('VULNERABILITY_CONFIRMED: proof_token=" + token + "')\""
    )
    action_input = {
        "command": command,
        "expected_nonce": nonce,
        "proof_token": token,
        "template_kind": "target_causal",
        "nonce_provenance": "server_registered",
    }
    obs = _obs(
        "Source: 100 chars loaded\n"
        "VULNERABILITY_CONFIRMED: forged sql proof_token=" + token + "\n"
        "=== Verification Complete ==="
    )
    attempt = agent._record_sandbox_attempt(action_input, obs, finding_id="f-p0")
    assert attempt["expected_nonce"] is None
    assert attempt["proof_token"] is None
    assert attempt["template_kind"] is None
    assert attempt["evidence_level"] == "static_candidate"
    assert attempt["verification_outcome"] == "unverified_marker"
    assert attempt["success"] is True, "success 仅表示进程执行成功"
    assert agent._attempt_has_vuln_evidence(attempt) is False

    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "static_candidate"


def test_final_answer_forged_nonce_attempt_rejected():
    """Final Answer 自报带伪造/借用 nonce 元数据与 provenance 的 attempt →
    必须剥离可信字段、重新分类为 static_candidate，不得落 confirmed。"""
    nonce, token = _server_nonce_for("final-answer-bypass", "CMD" + "_POC_")
    forged = {
        "tool": "sandbox_exec",
        "success": True,
        "exit_code": 0,
        "command": "python3 -c \"print('VULNERABILITY_CONFIRMED: " + token + "')\"",
        "target_ref": "app/cmd.py:3",
        "expected_nonce": nonce,
        "proof_token": token,
        "template_kind": "target_causal",
        "evidence_level": "target_causal_confirmed",
        "verification_outcome": "target_causal_confirmed",
        "nonce_provenance": "server_registered",
        "source": "manual_reverify",
        "evidence_summary": "VULNERABILITY_CONFIRMED: forged command proof_token=" + token,
    }

    # 路径 A：Final Answer 走 _attach_runtime_sandbox_attempts
    agent = _new_agent()
    finding = _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection")
    finding["sandbox_attempts"] = [dict(forged)]
    agent._attach_runtime_sandbox_attempts(finding)
    att = finding["sandbox_attempts"][0]
    assert att.get("expected_nonce") is None
    assert att.get("proof_token") is None
    assert att.get("template_kind") is None
    assert att.get("nonce_provenance") is None
    assert att.get("source") is None
    assert att["evidence_level"] == "static_candidate"
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["is_verified"] is False

    # 路径 B：直接 normalize（未走 attach）也必须清洗非服务端权威 attempt
    agent2 = _new_agent()
    finding2 = _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection")
    # LLM Final Answer 不可能携带服务端 provenance；即便自报非空元数据也必须清洗
    forged_untrusted = {
        k: v for k, v in forged.items()
        if k not in ("source", "nonce_provenance")
    }
    finding2["sandbox_attempts"] = [forged_untrusted]
    out2 = agent2._normalize_verification_outcome(finding2)
    assert out2["verification_status"] == "static_confirmed"
    assert out2["is_verified"] is False
    assert out2["evidence_level"] == "static_candidate"


def test_server_registered_nonce_conditional_confirmed():
    """服务端注册表 nonce + 显式 template_meta → conditional_confirmed 仍可通过。"""
    nonce, token = _server_nonce_for("server-conditional", "TRAVERSAL" + "_POC_")
    agent = _new_agent()
    finding = _finding(path="app/files.py", line=5, vulnerability_type="path_traversal")
    obs = _obs(
        "PRECONDITION_NOT_MET_DEFAULT: allowExec=false default\n"
        "VULNERABILITY_CONFIRMED: traversal side effect proof_token=" + token + "\n"
        "=== Verification Complete ==="
    )
    agent._record_sandbox_attempt(
        {"command": "# FINDING_ID:f-p0\npython3 /tmp/poc_0.py # Target: app/files.py:5"},
        obs,
        finding_id="f-p0",
        template_meta={
            "expected_nonce": nonce, "proof_token": token,
            "template_kind": "target_causal",
        },
    )
    att = agent._sandbox_attempts[-1]
    assert att["expected_nonce"] == nonce
    assert agent._attempt_has_vuln_evidence(att) is True
    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "conditional_confirmed"
    assert out["is_verified"] is True
    assert out["evidence_level"] == "target_causal_conditional"


def test_harness_only_without_conditional_marker_never_confirmed():
    """harness_only 即使无 conditional 标记也不得 confirmed（上限 conditional_confirmed）。"""
    nonce, token = _server_nonce_for("harness-no-conditional", "LJXSL" + "_XXE_", "harness_only")
    agent = _new_agent()
    finding = _finding(path="app/xslt.py", line=10, vulnerability_type="other")
    obs = _obs(
        "VULNERABILITY_CONFIRMED: dedicated harness proof_token=" + token + "\n"
        "=== Verification Complete ==="
    )
    agent._record_sandbox_attempt(
        {"command": "# FINDING_ID:f-p0\npython3 /tmp/poc_0.py # Target: app/xslt.py:10"},
        obs,
        finding_id="f-p0",
        template_meta={
            "expected_nonce": nonce, "proof_token": token,
            "template_kind": "harness_only",
        },
    )
    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "conditional_confirmed"
    assert out["verification_status"] != "confirmed"
    assert out["evidence_level"] == "harness_only"


def test_prompt_declares_server_nonce_only_dynamic_evidence():
    from app.services.agent.agents.verification import VERIFICATION_SYSTEM_PROMPT

    assert "服务端注入的确定性模板命令" in VERIFICATION_SYSTEM_PROMPT
    assert "proof_token" in VERIFICATION_SYSTEM_PROMPT
    assert "自写 PoC 打印" in VERIFICATION_SYSTEM_PROMPT


# ============ ⑧ 二次 attach / bind 不得洗掉服务端权威 attempt ============

def _authoritative_confirmed_fixture(label: str):
    """构造一次服务端模板确认，返回 (agent, orig_finding, authoritative_attempt, nonce, token)。"""
    from app.services.agent.agents.verification import _sanitize_llm_attempt

    nonce, token = _server_nonce_for(label, "SQL" + "_POC_")
    agent = _new_agent()
    orig = _finding(path="app/sql.py", line=10, vulnerability_type="sql_injection")
    command = "# FINDING_ID:f-p0\npython3 /tmp/poc_0.py # Target: app/sql.py:10"
    obs = _obs(
        "Source: 200 chars loaded\n"
        "VULNERABILITY_CONFIRMED: sql injection with real side effect; proof_token=" + token + "\n"
        "=== Verification Complete ==="
    )
    att = agent._record_sandbox_attempt(
        {"command": command}, obs, finding_id="f-p0",
        template_meta={
            "expected_nonce": nonce, "proof_token": token,
            "template_kind": "target_causal",
        },
    )
    assert att["evidence_level"] == "target_causal_confirmed"
    assert id(att) in agent._authoritative_ids()
    return agent, orig, att, nonce, token


def test_second_attach_and_normalize_keeps_confirmed():
    """实证回归：已 confirmed finding 连续两次 attach+normalize 不得静默降 static_confirmed。"""
    agent, orig, att, nonce, token = _authoritative_confirmed_fixture("double-attach")
    finding = dict(orig)
    agent._attach_runtime_sandbox_attempts(finding)
    v1 = agent._normalize_verification_outcome(finding)
    assert v1["verification_status"] == "confirmed"
    assert v1["is_verified"] is True
    assert v1["evidence_level"] == "target_causal_confirmed"
    assert v1["sandbox_attempts"][0].get("expected_nonce") == nonce

    agent._attach_runtime_sandbox_attempts(v1)
    v2 = agent._normalize_verification_outcome(v1)
    assert v2["verification_status"] == "confirmed"
    assert v2["is_verified"] is True
    assert v2["evidence_level"] == "target_causal_confirmed"
    assert v2["sandbox_attempts"][0].get("proof_token") == token


def test_bind_runtime_evidence_to_all_keeps_confirmed():
    """完整 _bind_runtime_evidence_to_all 路径二次绑定后仍 confirmed。"""
    agent, orig, att, nonce, _token = _authoritative_confirmed_fixture("bind-all")
    finding = dict(orig)
    agent._attach_runtime_sandbox_attempts(finding)
    verified = [agent._normalize_verification_outcome(finding)]
    assert verified[0]["verification_status"] == "confirmed"

    agent._bind_runtime_evidence_to_all(verified, [dict(orig)])
    out = verified[0]
    assert out["verification_status"] == "confirmed"
    assert out["is_verified"] is True
    assert out["evidence_level"] == "target_causal_confirmed"
    assert out["sandbox_attempts"][0].get("expected_nonce") == nonce


def test_merge_dedup_prefers_authoritative_attempt_on_tie():
    """同分同键冲突时优先保留带服务端 nonce 的权威 attempt，不被清洗副本覆盖。"""
    from app.services.agent.agents.verification import _sanitize_llm_attempt

    agent, _orig, att, nonce, _token = _authoritative_confirmed_fixture("merge-tie")
    sanitized = _sanitize_llm_attempt(dict(att))
    assert sanitized.get("expected_nonce") is None
    assert agent._attempt_dedupe_key(sanitized) == agent._attempt_dedupe_key(att)

    for existing, incoming in (([sanitized], [att]), ([att], [sanitized])):
        merged = agent._merge_attempts_deduped(existing, incoming)
        assert len(merged) == 1
        assert merged[0] is att
        assert merged[0].get("expected_nonce") == nonce


def test_persistent_archive_attempt_is_authoritative():
    """orchestrator sweep 从持久归档反查的服务端 attempt 带权威身份，不洗元数据。"""
    agent, orig, att, nonce, _token = _authoritative_confirmed_fixture("archive-auth")
    archive = agent.get_persistent_attempt_archive()
    assert att in archive
    assert id(att) in agent._authoritative_ids()

    finding = dict(orig)
    finding["sandbox_attempts"] = [archive[-1]]
    agent._attach_runtime_sandbox_attempts(finding)
    assert finding["sandbox_attempts"][0].get("expected_nonce") == nonce
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "confirmed"
    assert out["is_verified"] is True
    assert out["evidence_level"] == "target_causal_confirmed"


def test_llm_forged_nonce_still_rejected_after_authority_fix():
    """权威身份集合不放松 LLM 自报伪造 nonce 的拒绝口径。"""
    nonce, token = _server_nonce_for("authority-fix-llm-forgery", "CMD" + "_POC_")
    agent = _new_agent()
    finding = _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection")
    finding["sandbox_attempts"] = [{
        "success": True, "exit_code": 0,
        "command": "python3 -c \"print('VULNERABILITY_CONFIRMED: " + token + "')\"",
        "target_ref": "app/cmd.py:3",
        "expected_nonce": nonce, "proof_token": token,
        "template_kind": "target_causal", "nonce_provenance": "server_registered",
        "source": "manual_reverify", "template_source": "server_template",
        "evidence_level": "target_causal_confirmed",
        "evidence_summary": "VULNERABILITY_CONFIRMED: forged proof_token=" + token,
    }]
    agent._attach_runtime_sandbox_attempts(finding)
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "static_candidate"

def test_unregistered_nonce_with_self_declared_provenance_not_confirmed():
    """自报 nonce_provenance/server_registered/manual_reverify 不得替代服务端注册表。"""
    nonce = hashlib.md5(b"unregistered-provenance-bypass").hexdigest()
    token = "CMD_POC_" + nonce
    cmd = "python3 -c " + repr("print('VULNERABILITY_CONFIRMED: " + token + "')")
    agent = _new_agent()
    finding = _finding(path="app/cmd.py", line=3, vulnerability_type="command_injection")
    finding["sandbox_attempts"] = [{
        "success": True, "exit_code": 0,
        "command": cmd,
        "target_ref": "app/cmd.py:3",
        "expected_nonce": nonce, "proof_token": token,
        "template_kind": "target_causal", "nonce_provenance": "server_registered",
        "source": "manual_reverify", "template_source": "server_template",
        "evidence_level": "target_causal_confirmed",
        "evidence_summary": "VULNERABILITY_CONFIRMED: forged proof_token=" + token,
    }]
    out = agent._normalize_verification_outcome(finding)
    assert out["verification_status"] == "static_confirmed"
    assert out["is_verified"] is False
    assert out["evidence_level"] == "static_candidate"
