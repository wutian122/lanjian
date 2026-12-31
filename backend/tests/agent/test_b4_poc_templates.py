"""B4 PoC 模板增强测试（T4.1-T4.5）。

vfix4：认证缺失/多租户隔离/IDOR 无目标源码数据流因果，仅输出
STATIC_CANDIDATE_ONLY 候选，不再伪造动态确认；
SSRF 模板增强 + bridge 不可用降级，以及 mock 服务自清理约束。
"""
from app.services.agent.agents.verification import VerificationAgent


def _gen(vuln_type: str, title: str = "test"):
    """调用 _gen_sandbox_command 生成模板。"""
    agent = VerificationAgent.__new__(VerificationAgent)
    return agent._gen_sandbox_command(vuln_type, "app.py", 10, title, 0)


def test_poc_template_auth_missing():
    """T4.1: 认证缺失类生成动态 PoC——容器内 loopback mock 无认证接口。"""
    matched = _gen("auth_missing", "Missing Authentication on Sensitive API")
    assert matched is not None
    cmd = matched["input"]["command"]
    # 必须起本地 mock 服务（loopback，无需 bridge）
    assert "http.server" in cmd or "HTTPServer" in cmd or "http.server" in cmd
    assert "127.0.0.1" in cmd or "localhost" in cmd
    # vfix4：loopback mock 与目标源码无数据流因果，仅候选不确认
    assert "STATIC_CANDIDATE_ONLY" in cmd
    assert "VULNERABILITY_CONFIRMED" not in cmd
    # loopback 不需要 network_enabled
    assert matched["input"].get("network_enabled", False) is False


def test_poc_template_tenant_isolation():
    """T4.2: 多租户隔离类生成动态 PoC——mock 多用户数据 + 断言能读他人数据。"""
    matched = _gen("tenant_isolation", "Tenant Isolation Bypass")
    assert matched is not None
    cmd = matched["input"]["command"]
    assert "http.server" in cmd or "HTTPServer" in cmd
    assert "127.0.0.1" in cmd or "localhost" in cmd
    # vfix4：仅候选不确认
    assert "STATIC_CANDIDATE_ONLY" in cmd
    assert "VULNERABILITY_CONFIRMED" not in cmd
    assert matched["input"].get("network_enabled", False) is False


def test_poc_template_idor():
    """T4.3: IDOR 类生成动态 PoC——mock CRUD + 越权 ID 请求断言。"""
    matched = _gen("idor", "IDOR on user resource")
    assert matched is not None
    cmd = matched["input"]["command"]
    assert "http.server" in cmd or "HTTPServer" in cmd
    assert "127.0.0.1" in cmd or "localhost" in cmd
    # vfix4：仅候选不确认
    assert "STATIC_CANDIDATE_ONLY" in cmd
    assert "VULNERABILITY_CONFIRMED" not in cmd
    assert matched["input"].get("network_enabled", False) is False


def test_poc_template_ssrf():
    """T4.4: SSRF 模板仅源码门控 + 候选输出；不发任何 HTTP 请求，无需 bridge/network。"""
    matched = _gen("ssrf", "SSRF to cloud metadata")
    assert matched is not None
    cmd = matched["input"]["command"]
    # 增强后必须检查源码是否对用户 URL 做过滤
    assert "filter" in cmd.lower() or "validate" in cmd.lower() or "解析" in cmd
    # 候选口径保留元数据地址说明，但不得输出确认分支/注释字面量
    assert "169.254.169.254" in cmd
    assert "STATIC_CANDIDATE_ONLY" in cmd
    assert "print('VULNERABILITY_CONFIRMED:" not in cmd
    assert "print(f'VULNERABILITY_CONFIRMED:" not in cmd
    assert "VULNERABILITY_CONFIRMED" not in cmd
    # SSRF 不再发 HTTP 请求，无需网络 bridge
    assert matched["input"].get("network_enabled", False) is False


def test_ssrf_degraded_when_bridge_unavailable():
    """S4: bridge 不可用时 SSRF 不得降级为静态确认。

    模板必须不存在 STATIC_CONFIRMED / 降级静态确认分支；
    无法因果执行目标源码时只输出 STATIC_CANDIDATE_ONLY 候选。
    """
    matched = _gen("ssrf", "SSRF degraded")
    assert matched is not None
    cmd = matched["input"]["command"]
    assert "STATIC_CANDIDATE_ONLY" in cmd
    assert "STATIC_CONFIRMED" not in cmd
    assert "static_confirmed" not in cmd.lower()
    assert "降级静态确认" not in cmd


def test_poc_mock_self_cleanup():
    """T4.5: mock 服务自清理约束——随机高端口 + 5s 超时 + try/finally 自清理。"""
    for vtype in ("auth_missing", "tenant_isolation", "idor"):
        matched = _gen(vtype, "test")
        assert matched is not None
        cmd = matched["input"]["command"]
        # 必须用 try/finally 自清理 mock 服务
        assert "finally" in cmd
        # 必须有超时约束
        assert "timeout" in cmd.lower() or "5" in cmd
        # 必须关闭/清理 mock
        assert "shutdown" in cmd or "server_close" in cmd or "close" in cmd
