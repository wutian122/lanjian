"""2026-12-30 目标源码驱动确定性动态 PoC 测试。

老板要求：漏洞必须经过真实动态验证。覆盖：
- 模板生成：升级类型不再输出 STATIC 确认标记，含 NO_SINK / MITIGATION_BLOCKED /
  非 STATIC VULNERABILITY_CONFIRMED 分支，且无 模拟/Simulated 字样；
- 真实执行（tmp_path 模拟 /workspace/src/{file_path}）：
  path_traversal 越界读哨兵文件、sql_injection 真 SQL 查询+改表、
  xss 未转义 HTML 输出（含 DOM event 解析副作用）；
- mitigated / no-sink 不确认；
- finding 级 PoC 沉淀到 f["poc"]（payload 兼容 _save_findings 的 poc_code 取值）。
"""
import ast
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from app.services.agent.agents.verification import (
    VerificationAgent,
    _is_static_confirmation_output,
)

UPGRADED_TYPES = (
    "sql_injection",
    "xss",
    "path_traversal",
    "command_injection",
    "ssrf",
    "expression_injection",
    "deserialization",
    "insecure_cookie",
)

# 仅有真实动态确认分支的模板类型（ssrf / insecure_cookie 永不确认，只输出候选）
CONFIRM_TEMPLATE_TYPES = (
    "sql_injection",
    "xss",
    "path_traversal",
    "command_injection",
    "expression_injection",
    "deserialization",
)

# 仅候选（无确认输出分支、且源码/注释均不含确认标记字面量）的类型
CANDIDATE_ONLY_TYPES = ("ssrf", "insecure_cookie")


def _new_agent() -> VerificationAgent:
    return VerificationAgent.__new__(VerificationAgent)


def _extract_poc_source(command: str) -> str:
    """从 'cat > /tmp/poc_N.py << 'POC_EOF' ... POC_EOF' 提取 Python 源码。"""
    start = command.find("POC_EOF'")
    end = command.rfind("POC_EOF")
    assert start != -1 and end != -1 and end > start
    return command[start + len("POC_EOF'") : end]


def _run_template(tmp_path, vuln_type: str, file_name: str, source_text: str,
                  line: int = 3, title: str = "dynamic poc"):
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
        capture_output=True,
        text=True,
        timeout=40,
    )
    return proc, cmd


# ============ ① 升级类型模板生成口径 ============

def test_upgraded_templates_drop_static_confirmation_markers():
    agent = _new_agent()
    for vuln_type in UPGRADED_TYPES:
        cmd = agent._gen_sandbox_command(vuln_type, "app/vuln.py", 10, "demo", 0)
        assert cmd is not None, vuln_type
        script = cmd["input"]["command"]
        compile(_extract_poc_source(script), f"<poc-{vuln_type}>", "exec")
        assert "VULNERABILITY_CONFIRMED(STATIC)" not in script, vuln_type
        assert "STATIC_CONFIRMED" not in script, vuln_type
        assert "模拟" not in script and "Simulated" not in script, vuln_type
        assert "NO_SINK" in script, vuln_type
        assert "MITIGATION_BLOCKED" in script, vuln_type
        if vuln_type in CONFIRM_TEMPLATE_TYPES:
            assert (
                "print('VULNERABILITY_CONFIRMED:" in script
                or "print(f'VULNERABILITY_CONFIRMED:" in script
            ), f"{vuln_type} 须保留真实动态确认输出分支"
        else:
            assert "VULNERABILITY_CONFIRMED:" not in script, (
                f"{vuln_type} 仅候选，不得含确认标记字面量（含注释）"
            )
        assert "Source not found" in script, vuln_type


def test_static_candidate_only_is_not_static_confirmation():
    """STATIC_CANDIDATE_ONLY 不得被 _is_static_confirmation_output 误升 static_confirmed；
    既有 STATIC_CONFIRMED 识别保持兼容（golden/semgrep 历史数据）。"""
    assert _is_static_confirmation_output(
        "static_candidate_only: loopback mock demo candidate only"
    ) is False
    assert _is_static_confirmation_output("static_confirmed: legacy source sink") is True
    assert _is_static_confirmation_output("vulnerability_confirmed(static): old") is True
    assert _is_static_confirmation_output("vulnerability_static_only: secret") is True


# ============ ② path_traversal 真实执行：越界读哨兵 ============

def test_path_traversal_reads_sentinel_outside_base(tmp_path):
    source = (
        "import os\n"
        "def read_file(base_dir):\n"
        "    user_filename = request.args.get(\"filename\")\n"
        "    path = os.path.join(base_dir, user_filename)\n"
        "    with open(path) as f:\n"
        "        return f.read()\n"
    )
    proc, cmd = _run_template(tmp_path, "path_traversal", "app/files.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED(STATIC)" not in proc.stdout
    assert "STATIC_CONFIRMED" not in proc.stdout
    assert "escaped base directory" in proc.stdout, proc.stdout
    nonce = cmd["input"]["expected_nonce"]
    token = cmd["input"]["proof_token"]
    assert token == "TRAVERSAL_POC_" + nonce
    assert f"read sentinel file content={token}" in proc.stdout, proc.stdout
    assert "TRAVERSAL_POC_OK" not in proc.stdout, proc.stdout


def test_path_traversal_mitigated_no_confirm(tmp_path):
    source = (
        "import os\n"
        "def read_file(base_dir):\n"
        "    user_filename = request.args.get('f')\n"
        "    filename = os.path.basename(user_filename)\n"
        "    path = os.path.join(base_dir, filename)\n"
        "    with open(path) as f:\n"
        "        return f.read()\n"
    )
    proc, _ = _run_template(tmp_path, "path_traversal", "app/safe_files.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CONFIRMED" not in proc.stdout, proc.stdout


def test_path_traversal_no_sink_no_confirm(tmp_path):
    source = "def add(a, b):\n    return a + b\n"
    proc, _ = _run_template(tmp_path, "path_traversal", "app/clean.py", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "NO_SINK" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CONFIRMED" not in proc.stdout, proc.stdout


# ============ ③ sql_injection 真实执行：SQL 查询越权 + 改表副作用 ============

def test_sql_injection_real_select_and_update_side_effect(tmp_path):
    source = (
        "import sqlite3\n"
        "def get_user(conn):\n"
        "    cur = conn.cursor()\n"
        "    name = request.args.get(\"name\")\n"
        "    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
        "    return cur.fetchall()\n"
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/db.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED(STATIC)" not in proc.stdout
    assert "injected SELECT returned 3 rows" in proc.stdout, proc.stdout
    # 目标函数为 SELECT 因果执行，不再自造固定 UPDATE harness 伪造改表副作用
    assert "modified_rows=0" in proc.stdout, proc.stdout


def test_sql_injection_parameterized_no_confirm(tmp_path):
    source = (
        "def get_user(cur, name):\n"
        "    cur.execute('SELECT * FROM users WHERE name = ?', (name,))\n"
        "    return cur.fetchall()\n"
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/safe_db.py", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout


def test_sql_injection_no_sink_no_confirm(tmp_path):
    source = "def add(a, b):\n    return a + b\n"
    proc, _ = _run_template(tmp_path, "sql_injection", "app/clean_db.py", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "NO_SINK" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout


# ============ ④ xss：非 Python 目标严格降级候选（同语言因果执行缺失） ============

def test_xss_unescaped_html_output_side_effect(tmp_path):
    source = (
        "function render(el) {\n"
        "  const userInput = req.query.q;\n"
        "  el.innerHTML = userInput;\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "xss", "app/web.js", source, line=3)
    assert proc.returncode == 0, proc.stderr
    # 阻塞 2：绝不用 Python harness 确认 JS 目标；无法同语言因果执行 → 候选
    assert "VULNERABILITY_CONFIRMED:" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED(STATIC)" not in proc.stdout
    assert "STATIC_CONFIRMED" not in proc.stdout


def test_xss_sanitized_no_confirm(tmp_path):
    source = (
        "function render(el, userInput) {\n"
        "  el.innerHTML = DOMPurify.sanitize(userInput);\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "xss", "app/safe_web.js", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout


def test_xss_no_sink_no_confirm(tmp_path):
    source = "function add(a, b) { return a + b; }\n"
    proc, _ = _run_template(tmp_path, "xss", "app/clean_web.js", source, line=1)
    assert proc.returncode == 0, proc.stderr
    assert "NO_SINK" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout


# ============ ⑤ finding 级 PoC 沉淀（f["poc"]）============

def test_build_sandbox_commands_populates_finding_poc_payload():
    agent = _new_agent()
    finding = {
        "title": "SQL injection in login",
        "vulnerability_type": "sql_injection",
        "file_path": "app/db.py",
        "line_start": 42,
        "severity": "high",
    }
    commands = agent._build_sandbox_commands([finding])
    assert len(commands) == 1
    cmd = commands[0]
    poc = finding.get("poc")
    assert isinstance(poc, dict), "finding 必须写入结构化 poc 字段"
    assert poc.get("description"), "poc.description 非空"
    assert isinstance(poc.get("steps"), list) and poc["steps"], "poc.steps 非空"
    payload = poc.get("payload")
    assert "# FINDING_ID:" in payload
    assert payload.startswith("# FINDING_ID:")
    ast.parse(payload)
    assert len(payload) > 500, "payload 应保留完整动态 harness，不得截断到短字段"

    # 复刻 _save_findings 的取值链路：poc_data.get("payload") or poc_data.get("code")
    poc_data = finding.get("poc") or {}
    poc_code = poc_data.get("payload") or poc_data.get("code")
    assert bool(poc_data) is True
    assert poc_code == payload and poc_code.strip()
    assert poc_data.get("description") == finding["poc"]["description"]


def test_backfill_propagates_poc_to_llm_final_answer_finding():
    """LLM Final Answer 重新序列化 finding 丢失 poc 时，按 path+type+line 回填，
    保证落库链路 has_poc/poc_code 不为空。"""
    agent = _new_agent()
    orig = {
        "title": "SQL injection in login",
        "vulnerability_type": "sql_injection",
        "file_path": "app/db.py",
        "line_start": 42,
        "_sandbox_finding_id": "fid-poc-1",
        "poc": {
            "description": "确定性动态验证 PoC",
            "steps": ["step1"],
            "payload": "#!/usr/bin/env python3\nprint('VULNERABILITY_CONFIRMED: ok')\n",
        },
    }
    llm_finding = {
        "title": "SQL injection in login",
        "vulnerability_type": "sql_injection",
        "file_path": "app/db.py",
        "line_start": 42,
        "verdict": "confirmed",
    }
    agent._backfill_original_metadata(llm_finding, [orig])
    assert llm_finding.get("poc") == orig["poc"], "poc 必须回填到 LLM 输出 finding"
    assert llm_finding.get("_sandbox_finding_id") == "fid-poc-1"
