"""2026-12-30 自动验证 ≥95%：前提/缓解门 + 动态模板单测。

覆盖：
- assess_precondition_mitigation 各类硬模式（XML resolver/LocalResolver/DOCTYPE、
  path 前缀剥离/readOnly、SSRF context.getResource、EL API、SSI allowExec、
  XSLT listings/xslt 默认）；
- compute_verification_status 新状态优先级（conditional_confirmed / static 候选 /
  mitigation → false_positive / marker）；
- 专用动态模板生成（XSLT 哨兵 JDK11、SSI tokenizer+exec、XML mitigation），
  脚本 Python 语法可编译、无伪造/模拟字样。
"""
import os
from pathlib import Path

from app.services.agent.agents.verification import (
    VerificationAgent,
    _register_server_template_nonce,
    assess_precondition_mitigation,
    compute_verification_status,
)


def _finding(**overrides):
    f = {
        "title": "test finding",
        "vulnerability_type": "other",
        "file_path": "app/Foo.java",
        "line_start": 10,
    }
    f.update(overrides)
    return f


_PROOF_NONCE = "40a7862349a6bc6896007ea077843f42"
_PROOF_TOKEN = "SQL_POC_" + _PROOF_NONCE
# P0 收紧后服务端注册表为唯一可信来源；本测试的合成强证据由测试侧显式登记。
_register_server_template_nonce(_PROOF_NONCE, _PROOF_TOKEN, "target_causal")


def _strong_attempt(**overrides):
    a = {
        "success": True,
        "exit_code": 0,
        "target_ref": "app/Foo.java:10",
        "command": "python3 poc.py",
        "expected_nonce": _PROOF_NONCE,
        "proof_token": _PROOF_TOKEN,
        "template_kind": "target_causal",
        "nonce_provenance": "server_registered",
        "evidence_summary": (
            "VULNERABILITY_CONFIRMED: real proof with side effect file created; "
            "proof_token=" + _PROOF_TOKEN
        ),
    }
    a.update(overrides)
    return a


def _static_attempt(**overrides):
    a = {
        "success": True,
        "exit_code": 0,
        "static_evidence": True,
        "evidence_summary": "STATIC_CONFIRMED: source sink pattern found",
    }
    a.update(overrides)
    return a


# ============ P3 前提/缓解门分支 ============

class TestPreconditionGate:
    def test_xml_entity_resolver_ignored_external_is_mitigated(self):
        src = (
            'documentBuilderFactory.setExpandEntityReferences(false);\n'
            'documentBuilder.setEntityResolver(new WebdavResolver(ctx));\n'
            'private static class WebdavResolver implements EntityResolver {\n'
            '  public InputSource resolveEntity(String p, String s) {\n'
            '    return new InputSource(new StringReader("Ignored external entity"));\n'
            '  }}\n'
        )
        f = _finding(title="WebdavServlet DocumentBuilderFactory DOCTYPE", vulnerability_type="other")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"
        assert any(m["kind"] == "entity_resolver_discards_external" for m in gate["mitigations"])
        status, verified, _ = compute_verification_status(
            {**f, "precondition_gate": gate}, []
        )
        assert status == "false_positive" and verified is False

    def test_local_resolver_block_external_default_true_is_mitigated(self):
        src = (
            "String blockExternalString = ctxt.getServletContext().getInitParameter(Constants.XML_BLOCK_EXTERNAL_INIT_PARAM);\n"
            "boolean blockExternal;\n"
            "if (blockExternalString == null) {\n"
            "    blockExternal = true;\n"
            "} else {\n"
            "    blockExternal = Boolean.parseBoolean(blockExternalString);\n"
            "}\n"
            "this.entityResolver = new LocalResolver(ids1, ids2, blockExternal);\n"
        )
        f = _finding(title="JspDocumentParser SAXParserFactory DOCTYPE", vulnerability_type="other")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"
        assert any(m["kind"] == "local_resolver_block_external_default_true" for m in gate["mitigations"])

    def test_disallow_doctype_decl_true_is_mitigated(self):
        src = 'factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
        f = _finding(title="XML parser DOCTYPE", vulnerability_type="xxe")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"

    def test_html_manager_path_prefix_stripped_is_mitigated(self):
        src = (
            "String filename = warPart.getSubmittedFileName();\n"
            "if (filename.lastIndexOf('\\\\') >= 0) {\n"
            "    filename = filename.substring(filename.lastIndexOf('\\\\') + 1);\n"
            "}\n"
            "if (filename.lastIndexOf('/') >= 0) {\n"
            "    filename = filename.substring(filename.lastIndexOf('/') + 1);\n"
            "}\n"
            "if (!validateContextName(cn, out, sm)) {}\n"
        )
        f = _finding(title="WAR 上传文件名拼接 appBase 路径", vulnerability_type="path_traversal")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"
        assert any(m["kind"] == "path_separator_stripped" for m in gate["mitigations"])

    def test_defaultservlet_readonly_true_is_mitigated(self):
        src = (
            "protected boolean readOnly = true;\n"
            "protected boolean isReadOnly() { return readOnly || resources.isReadOnly(); }\n"
            "protected void doPut(HttpServletRequest req, HttpServletResponse resp) {\n"
            "  if (isReadOnly()) { return; }\n"
            "  String path = getRelativePath(req);\n"
            "}\n"
        )
        f = _finding(title="DefaultServlet doPut 使用请求相对路径", vulnerability_type="path_traversal")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"
        assert any(m["kind"] == "read_only_default_true" for m in gate["mitigations"])

    def test_ssrf_context_getresource_is_mitigated(self):
        src = (
            "protected URLConnection getURLConnection(String originalPath, boolean virtual) {\n"
            "  URL url = context.getResource(path);\n"
            "  if (url == null) throw new IOException();\n"
            "  return url.openConnection();\n"
            "}\n"
        )
        f = _finding(title="SSIServletExternalResolver URL.openConnection", vulnerability_type="ssrf")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"
        assert any(m["kind"] == "servlet_context_resource_only" for m in gate["mitigations"])

    def test_elprocessor_api_design_is_mitigated(self):
        src = "public <T> T eval(String expression) { return getValue(expression, Object.class); }\n"
        f = _finding(
            title="jakarta.el.ELProcessor.eval 动态表达式",
            vulnerability_type="other",
            file_path="java/jakarta/el/ELProcessor.java",
        )
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"
        assert any(m["kind"] == "api_design_no_entry" for m in gate["mitigations"])
        status, verified, _ = compute_verification_status({**f, "precondition_gate": gate}, [])
        assert status == "false_positive" and verified is False

    def test_ssi_allow_exec_default_false_is_conditional(self):
        src = (
            "String substitutedValue = ssiMediator.substituteVariables(paramValue);\n"
            "tokens.add(current.toString());\n"
            "String[] cmdArray = tokens.toArray(new String[0]);\n"
            "Process proc = rt.exec(cmdArray);\n"
        )
        rel = (
            "protected boolean allowExec = false;\n"
            "allowExec = Boolean.parseBoolean(getServletConfig().getInitParameter(\"allowExec\"));\n"
            "if (allowExec) { registerCommand(\"exec\", new SSIExec()); }\n"
        )
        f = _finding(
            title="SSI #exec cmd 指令通过 Runtime.exec 执行",
            vulnerability_type="command_injection",
            file_path="java/org/apache/catalina/ssi/SSIExec.java",
            line_start=92,
        )
        gate = assess_precondition_mitigation(f, source_text=src, related_text=rel)
        assert gate["verdict"] == "conditional"
        assert gate["default_config_reachable"] is False
        assert gate["required_preconditions"]
        assert gate["mitigations"] == []  # allowExec 是真门控，不是缓解
        status, verified, _ = compute_verification_status(
            {**f, "precondition_gate": gate}, [_strong_attempt(target_ref="java/org/apache/catalina/ssi/SSIExec.java:92")]
        )
        assert status == "conditional_confirmed" and verified is True

    def test_xslt_unhardened_default_listings_false_is_conditional(self):
        src = (
            "protected boolean listings = false;\n"
            "protected boolean readOnly = true;\n"
            "protected String localXsltFile = null;\n"
            "TransformerFactory tFactory = TransformerFactory.newInstance();\n"
            "Transformer transformer = tFactory.newTransformer(xsltSource);\n"
        )
        f = _finding(
            title="DefaultServlet 目录列表 XSLT 转换 TransformerFactory",
            vulnerability_type="other",
            file_path="java/org/apache/catalina/servlets/DefaultServlet.java",
            line_start=1820,
        )
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "conditional"
        assert any("listings=true" in p for p in gate["required_preconditions"])
        status, verified, _ = compute_verification_status(
            {**f, "precondition_gate": gate},
            [_strong_attempt(target_ref="java/org/apache/catalina/servlets/DefaultServlet.java:1820")],
        )
        assert status == "conditional_confirmed" and verified is True

    def test_defaultservlet_secure_entity_resolver_does_not_mitigate_xslt(self):
        """回归：完整 DefaultServlet 源码自带 SecureEntityResolver implements EntityResolver2、
        getCanonicalFile.startsWith 与「写入」描述，但 XSLT finding 不应被误判 mitigated。
        （vfix1 曾因此把 F1 判 false_positive；vfix2 已收窄规则。）"""
        src = (
            "protected boolean listings = false;\n"
            "protected String localXsltFile = null;\n"
            "TransformerFactory tFactory = TransformerFactory.newInstance();\n"
            "builder.setEntityResolver(secureEntityResolver);\n"
            "private static class SecureEntityResolver implements EntityResolver2 {\n"
            "  public InputSource resolveEntity(String p, String s) { throw new SAXException(); }\n"
            "}\n"
            "if (!candidate.getCanonicalFile().toPath().startsWith(base.getCanonicalFile().toPath())) {}\n"
        )
        f = _finding(
            title="DefaultServlet 目录列表 XSLT 转换使用未加固的 TransformerFactory",
            vulnerability_type="other",
            file_path="java/org/apache/catalina/servlets/DefaultServlet.java",
            line_start=1820,
            description="webapp 目录下的 listings.xslt（可由 PUT/WebDAV 写入）",
        )
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "conditional"
        assert gate["mitigations"] == []
        assert all(m.get("kind") != "path_normalization_boundary" for m in gate["mitigations"])

    def test_unknown_source_does_not_guess(self):
        f = _finding(title="generic", vulnerability_type="sql_injection")
        gate = assess_precondition_mitigation(f, source_text="")
        assert gate["verdict"] == "unknown"
        assert gate["source_checked"] is False

    def test_xslt_source_rechecks_hardening(self):
        src = (
            "TransformerFactory tf = TransformerFactory.newInstance();\n"
            'tf.setFeature("http://javax.xml.XMLConstants/feature/secure-processing", true);\n'
            'tf.setAttribute("http://javax.xml.XMLConstants/property/accessExternalDTD", "");\n'
        )
        f = _finding(title="XSLT TransformerFactory", vulnerability_type="other")
        gate = assess_precondition_mitigation(f, source_text=src)
        assert gate["verdict"] == "mitigated"


# ============ P1 状态机优先级 ============

class TestComputeVerificationWithGate:
    def test_dynamic_strong_without_gate_is_confirmed(self):
        f = _finding()
        status, verified, _ = compute_verification_status(f, [_strong_attempt()])
        assert status == "confirmed" and verified is True

    def test_static_only_is_candidate_not_verified(self):
        f = _finding()
        status, verified, notes = compute_verification_status(f, [_static_attempt()])
        assert status == "static_confirmed" and verified is False
        assert notes.get("verification_tier") == "static_candidate"

    def test_strong_with_mitigated_gate_is_false_positive(self):
        f = _finding(precondition_gate={"verdict": "mitigated", "mitigations": [{"kind": "x"}]})
        status, verified, _ = compute_verification_status(f, [_strong_attempt()])
        assert status == "false_positive" and verified is False

    def test_strong_with_conditional_marker_is_conditional_without_gate(self):
        f = _finding()
        a = _strong_attempt(evidence_summary=(
            "PRECONDITION_NOT_MET_DEFAULT: allowExec=false default\n"
            "VULNERABILITY_CONFIRMED: command executed proof file created; "
            "proof_token=" + _PROOF_TOKEN
        ))
        status, verified, _ = compute_verification_status(f, [a])
        assert status == "conditional_confirmed" and verified is True

    def test_mitigation_blocked_marker_without_gate_is_false_positive(self):
        """vfix4 r2 阻塞 3：MITIGATION_BLOCKED 无污点门（TAINT_GATE_PROVEN）
        不得先于污点门无条件短路成 false_positive。"""
        f = _finding()
        a = _strong_attempt(evidence_summary=(
            "MITIGATION_BLOCKED: EntityResolver ignores external entities"
        ))
        status, verified, _ = compute_verification_status(f, [a])
        assert status != "false_positive" and verified is False
        assert status == "not_reproducible"

    def test_mitigation_blocked_with_taint_gate_is_false_positive(self):
        f = _finding()
        a = _strong_attempt(evidence_summary=(
            "TAINT_GATE_PROVEN: explicit user-controlled source reaches sink\n"
            "MITIGATION_BLOCKED: source-proven mitigation bound to sink argument"
        ))
        status, verified, _ = compute_verification_status(f, [a])
        assert status == "false_positive" and verified is False


# ============ P2 专用模板生成 ============

def _extract_poc_source(command: str) -> str:
    start = command.find("POC_EOF'")
    end = command.rfind("POC_EOF")
    assert start != -1 and end != -1 and end > start
    return command[start + len("POC_EOF'"):end]


class TestSpecialTemplates:
    def _gen(self, vuln_type, path, line, title):
        agent = VerificationAgent.__new__(VerificationAgent)
        return agent._gen_sandbox_command(vuln_type, path, line, title, 0)

    def test_xslt_special_template_compiles_and_markers(self):
        cmd = self._gen(
            "other",
            "java/org/apache/catalina/servlets/DefaultServlet.java",
            1820,
            "DefaultServlet 目录列表 XSLT 转换使用未加固的 TransformerFactory（DOCTYPE 未禁用）",
        )
        assert cmd is not None
        command = cmd["input"]["command"]
        assert "TransformerFactory.newInstance()" in command
        assert "PRECONDITION_NOT_MET_DEFAULT" in command
        assert "VULNERABILITY_CONFIRMED: XSLT external entity" in command
        assert "MITIGATION_BLOCKED" in command
        assert "STATIC_CONFIRMED" not in command
        assert "模拟" not in command and "Simulated" not in command
        script = _extract_poc_source(command)
        compile(script, "<poc-xslt>", "exec")

    def test_ssi_special_template_compiles_and_markers(self):
        cmd = self._gen(
            "command_injection",
            "java/org/apache/catalina/ssi/SSIExec.java",
            92,
            "SSI #exec cmd 指令通过 Runtime.exec 执行外部命令（受 allowExec 门控）",
        )
        assert cmd is not None
        command = cmd["input"]["command"]
        # P0: 固定 proof token 改为运行时随机 nonce 派生 token（模板 + 命令元数据双记录）
        assert "SSI_EXEC_PROOF_OK" not in command
        assert cmd["input"].get("expected_nonce")
        assert cmd["input"].get("proof_token", "").startswith("SSI_EXEC_")
        assert cmd["input"]["expected_nonce"] in cmd["input"]["proof_token"]
        assert cmd["input"]["proof_token"] in command
        assert cmd["input"].get("template_kind") == "harness_only"
        assert "PRECONDITION_NOT_MET_DEFAULT: allowExec=false" in command
        assert "VULNERABILITY_CONFIRMED: SSIExec tokenizer" in command
        assert "STATIC_CONFIRMED" not in command
        assert "模拟" not in command and "Simulated" not in command
        script = _extract_poc_source(command)
        compile(script, "<poc-ssi>", "exec")

    def test_xml_parser_special_template_compiles_and_markers(self):
        cmd = self._gen(
            "other",
            "java/org/apache/catalina/servlets/WebdavServlet.java",
            575,
            "WebdavServlet DocumentBuilderFactory 未禁用 DOCTYPE（依赖 EntityResolver 缓解）",
        )
        assert cmd is not None
        command = cmd["input"]["command"]
        assert "MITIGATION_BLOCKED" in command
        assert "SUSPICIOUS_SINK_ONLY" in command
        assert "VULNERABILITY_CONFIRMED" not in command
        script = _extract_poc_source(command)
        compile(script, "<poc-xml>", "exec")

    def test_generic_other_no_static_confirmed(self):
        cmd = self._gen("other", "app/Thing.java", 10, "generic other sink")
        assert cmd is not None
        assert "STATIC_CONFIRMED" not in cmd["input"]["command"]
        assert "SUSPICIOUS_SINK_ONLY" in cmd["input"]["command"]


# ============ 运行时从 project_root 读源码 ============

class TestProjectRootGateIntegration:
    def test_normalize_reads_source_from_project_root(self, tmp_path: Path):
        target = tmp_path / "java" / "org" / "apache" / "catalina" / "servlets" / "WebdavServlet.java"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            'documentBuilder.setEntityResolver(new WebdavResolver(ctx));\n'
            '// return new InputSource(new StringReader("Ignored external entity"));\n',
            encoding="utf-8",
        )
        agent = VerificationAgent.__new__(VerificationAgent)

        class _Cfg:
            name = "Verification"

        agent.config = _Cfg()
        agent._project_root = str(tmp_path)
        agent._sandbox_attempts = []
        agent._runtime_attempts_by_finding_id = {}
        finding = _finding(
            title="WebdavServlet DocumentBuilderFactory DOCTYPE",
            vulnerability_type="other",
            file_path="java/org/apache/catalina/servlets/WebdavServlet.java",
            line_start=575,
        )
        normalized = agent._normalize_verification_outcome(finding)
        assert normalized["verification_status"] == "false_positive"
        assert normalized["precondition_gate"]["source_checked"] is True
        assert normalized["precondition_gate"]["verdict"] == "mitigated"
