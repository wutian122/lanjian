"""B2–B7 动态 PoC 误确认/误证伪回归守卫（2026-12-30）。

覆盖：
- B3 command_injection：Python subprocess argv 列表（shell=False）、Java ProcessBuilder
  数组形式不得误确认；危险 shell 形式仍可动态确认。
- B4 xss/insecure_cookie：Jinja2 自造 autoescape=False 环境、XSS 常量/无污点输入、
  cookie 恒真断言不得确认；cookie 源码缺失 flags 仅候选。
- B5 ssrf：目标源码污点 URL 进入 HTTP sink 也只输出候选，不得自建 loopback server
  证明元数据可达；同函数校验可阻断，别处校验不得误阻断。
- B6 sql_injection/expression_injection/deserialization：常量 SQL、常量 pickle、
  Jinja 模板表达式、Python/JS 文件注释里的 ObjectInputStream 不得误确认。
- B7 缓解门按函数/窗口作用域：别处的 basename/DOMPurify/validateUrl/flag 不得误判
  MITIGATION_BLOCKED；SQL `cur.execute(sql, params)` 中 `sql` 由拼接构造时不得误判
  参数化；line_start=0 或偏移 >40 仍能定位最近 sink。
- S5 file_path 带 `:line` 后缀时读取源码前规范化，且不修改 finding 的 file_path。
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from app.services.agent.agents.verification import VerificationAgent


def _new_agent() -> VerificationAgent:
    return VerificationAgent.__new__(VerificationAgent)


def _extract_poc_source(command: str) -> str:
    start = command.find("POC_EOF'\n")
    end = command.rfind("\nPOC_EOF")
    assert start != -1 and end != -1 and end > start
    return command[start + len("POC_EOF'\n") : end]


def _run_template(tmp_path, vuln_type: str, file_name: str, source_text: str,
                  line: int = 3, title: str = "guard"):
    agent = _new_agent()
    cmd = agent._gen_sandbox_command(vuln_type, file_name, line, title, 0)
    assert cmd is not None, f"{vuln_type} 应生成模板命令"
    command = cmd["input"]["command"]
    script = _extract_poc_source(command)
    compile(script, f"<poc-{vuln_type}>", "exec")

    src_dir = tmp_path / "src"
    target = src_dir / file_name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source_text, encoding="utf-8")

    script = script.replace("/workspace/src/", src_dir.as_posix() + "/")
    poc_path = tmp_path / f"poc_{vuln_type}_{abs(hash(source_text))}.py"
    poc_path.write_text(script, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(poc_path)],
        capture_output=True,
        text=True,
        timeout=40,
    )
    return proc, cmd


# ============ B3 command_injection ============

def test_command_injection_python_subprocess_argv_list_not_confirmed(tmp_path):
    source = (
        "import subprocess\n"
        "def run(user_input):\n"
        "    subprocess.run(['ls', user_input])\n"
    )
    proc, _ = _run_template(tmp_path, "command_injection", "app/cmd_safe.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout


def test_command_injection_java_processbuilder_array_not_confirmed(tmp_path):
    source = (
        "public class A {\n"
        "  public void run(String user_input) {\n"
        '    new ProcessBuilder("ls", user_input).start();\n'
        "  }\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "command_injection", "app/A.java", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout


def test_command_injection_python_os_system_tainted_confirmed(tmp_path):
    source = (
        "import os\n"
        "def run():\n"
        "    user_input = request.args.get(\"cmd\")\n"
        '    os.system(f"echo {user_input}")\n'
    )
    proc, _ = _run_template(tmp_path, "command_injection", "app/cmd_vuln.py", source, line=4)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


# ============ B4 xss / insecure_cookie ============

def test_xss_jinja_self_created_autoescape_environment_not_confirmed(tmp_path):
    source = (
        "from flask import request, render_template_string\n"
        "def view():\n"
        '    return render_template_string(request.args.get("t"))\n'
    )
    proc, _ = _run_template(tmp_path, "xss", "app/xss_jinja.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_xss_dom_constant_rhs_not_confirmed(tmp_path):
    source = (
        "function render(el, userInput) {\n"
        '  el.innerHTML = "hello";\n'
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "xss", "app/xss_const.js", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_insecure_cookie_missing_flags_only_candidate_not_tautological_confirm(tmp_path):
    source = (
        "def login(resp, token):\n"
        '    resp.set_cookie("session", token)\n'
    )
    proc, cmd = _run_template(tmp_path, "insecure_cookie", "app/cookie.py", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout
    script = _extract_poc_source(cmd["input"]["command"])
    # 不再自建 HTTP server 用源码正则反推响应头做恒真断言
    assert "http.server" not in script
    assert "missing_observed" not in script


def test_insecure_cookie_flags_in_other_function_not_mitigated(tmp_path):
    source = (
        "def safe_cookie(resp, token):\n"
        '    resp.set_cookie("safe", token, httponly=True, secure=True)\n'
        "\n"
        "def login(resp, token):\n"
        '    resp.set_cookie("session", token)\n'
    )
    proc, _ = _run_template(tmp_path, "insecure_cookie", "app/cookie_other.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_insecure_cookie_httponly_false_not_treated_as_mitigation(tmp_path):
    source = (
        "def login(resp, token):\n"
        '    resp.set_cookie("session", token, httponly=False, secure=False)\n'
    )
    proc, _ = _run_template(tmp_path, "insecure_cookie", "app/cookie_false.py", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


# ============ B5 ssrf ============

def test_ssrf_tainted_url_only_candidate_never_confirmed(tmp_path):
    source = (
        "import requests\n"
        "def fetch(url):\n"
        "    return requests.get(url)\n"
    )
    proc, cmd = _run_template(tmp_path, "ssrf", "app/ssrf.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout
    script = _extract_poc_source(cmd["input"]["command"])
    # 不再自建 loopback HTTP server 充当目标 SSRF 证明
    assert "import http.server" not in script
    assert "HTTPServer(('127.0.0.1'" not in script
    assert "169.254.169.254" in script


def test_ssrf_mitigation_in_other_function_not_applied(tmp_path):
    source = (
        "import requests\n"
        "def validateUrl(url):\n"
        '    return url.startswith("https://trusted.example/")\n'
        "\n"
        "def fetch(url):\n"
        "    return requests.get(url)\n"
    )
    proc, _ = _run_template(tmp_path, "ssrf", "app/ssrf_other.py", source, line=6)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_ssrf_same_function_validation_mitigated(tmp_path):
    source = (
        "import requests\n"
        "def fetch(url):\n"
        "    if not validateUrl(url):\n"
        '        raise ValueError("bad")\n'
        "    return requests.get(url)\n"
    )
    proc, _ = _run_template(tmp_path, "ssrf", "app/ssrf_safe.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout


# ============ B6 sql / expression / deserialization ============

def test_sql_constant_execute_not_confirmed(tmp_path):
    source = (
        "def q(conn):\n"
        "    cur = conn.cursor()\n"
        '    cur.execute("SELECT 1")\n'
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/sql_const.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_sql_parameterized_constant_sql_variable_mitigated(tmp_path):
    source = (
        "def q(cur, name, params):\n"
        '    sql = "SELECT * FROM users WHERE name = ?"\n'
        "    cur.execute(sql, params)\n"
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/sql_param_var.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout


def test_sql_concatenated_sql_variable_with_params_not_misjudged_parameterized(tmp_path):
    source = (
        "def q(cur):\n"
        "    name = request.args.get(\"name\")\n"
        "    sql = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
        "    cur.execute(sql, ())\n"
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/sql_concat_var.py", source, line=4)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


def test_sql_line_start_zero_and_offset_beyond_40_locate_sink(tmp_path):
    padding = "".join(f"# padding line {i}\n" for i in range(55))
    source = (
        padding
        + "def q(cur):\n"
        + "    name = request.args.get(\"name\")\n"
        + "    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
    )
    proc_zero, _ = _run_template(tmp_path, "sql_injection", "app/sql_pad0.py", source, line=0)
    assert proc_zero.returncode == 0, proc_zero.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc_zero.stdout, proc_zero.stdout
    proc_offset, _ = _run_template(tmp_path, "sql_injection", "app/sql_pad1.py", source, line=1)
    assert proc_offset.returncode == 0, proc_offset.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc_offset.stdout, proc_offset.stdout


def test_expression_injection_jinja_environment_not_self_confirmed(tmp_path):
    source = (
        "from jinja2 import Environment\n"
        "def t(user_input):\n"
        "    env = Environment(autoescape=False)\n"
        "    return env.from_string(user_input).render()\n"
    )
    proc, _ = _run_template(tmp_path, "expression_injection", "app/expr_jinja.py", source, line=4)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_deserialization_python_comment_objectinputstream_not_java_confirmed(tmp_path):
    source = (
        "# ObjectInputStream readObject XMLDecoder\n"
        "def f(x):\n"
        "    return x\n"
    )
    proc, _ = _run_template(tmp_path, "deserialization", "app/deser_comment.py", source, line=1)
    assert proc.returncode == 0, proc.stderr
    assert "NO_SINK" in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "JAVA_DESER" not in proc.stdout, proc.stdout


def test_deserialization_pickle_constant_not_confirmed(tmp_path):
    source = (
        "import pickle\n"
        "def f():\n"
        '    return pickle.loads(b"abc")\n'
    )
    proc, _ = _run_template(tmp_path, "deserialization", "app/deser_const.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_deserialization_pickle_tainted_confirmed(tmp_path):
    source = (
        "import pickle\n"
        "def f(request):\n"
        "    return pickle.loads(request.data)\n"
    )
    proc, _ = _run_template(tmp_path, "deserialization", "app/deser_vuln.py", source, line=3)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


# ============ B7 mitigation scope / line window ============

def test_path_traversal_mitigation_in_other_function_not_applied(tmp_path):
    source = (
        "import os\n"
        "def other(x):\n"
        "    return os.path.basename(x)\n"
        "\n"
        "def read_file(base_dir):\n"
        "    user_filename = request.args.get(\"filename\")\n"
        "    path = os.path.join(base_dir, user_filename)\n"
        "    with open(path) as f:\n"
        "        return f.read()\n"
    )
    proc, _ = _run_template(tmp_path, "path_traversal", "app/path_other.py", source, line=8)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


def test_path_traversal_line_start_offset_beyond_40_confirms(tmp_path):
    padding = "".join(f"# padding {i}\n" for i in range(55))
    source = (
        padding
        + "import os\n"
        + "def read_file(base_dir):\n"
        + "    user_filename = request.args.get(\"filename\")\n"
        + "    path = os.path.join(base_dir, user_filename)\n"
        + "    with open(path) as f:\n"
        + "        return f.read()\n"
    )
    proc, _ = _run_template(tmp_path, "path_traversal", "app/path_pad.py", source, line=1)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


def test_xss_mitigation_in_other_function_not_applied(tmp_path):
    source = (
        "function safe(x) {\n"
        "  return DOMPurify.sanitize(x);\n"
        "}\n"
        "function render(el) {\n"
        "  const userInput = req.query.q;\n"
        "  el.innerHTML = userInput;\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "xss", "app/xss_other.js", source, line=6)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    # JS 目标无同语言因果执行 → 不得确认，降级候选
    assert "VULNERABILITY_CONFIRMED:" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


# ============ S5 file_path :line suffix normalization ============

def test_file_path_with_line_suffix_normalized_without_mutating_finding(tmp_path):
    agent = _new_agent()
    finding = {
        "title": "SQL injection",
        "vulnerability_type": "sql_injection",
        "file_path": "app/db.py:42",
        "line_start": 42,
        "severity": "high",
    }
    commands = agent._build_sandbox_commands([finding])
    assert len(commands) == 1
    command = commands[0]["command"]
    assert "/workspace/src/app/db.py'" in command
    assert "/workspace/src/app/db.py:42" not in command
    # 外部 finding 的 file_path 字段保持不变
    assert finding["file_path"] == "app/db.py:42"

    # 实跑：源码位于 app/db.py（而非 app/db.py:42），不应误报 Source not found
    source = (
        "def q(cur):\n"
        "    name = request.args.get(\"name\")\n"
        "    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
    )
    src_dir = tmp_path / "src"
    target = src_dir / "app" / "db.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    script = _extract_poc_source(command)
    script = script.replace("/workspace/src/", src_dir.as_posix() + "/")
    poc_path = tmp_path / "poc_s5.py"
    poc_path.write_text(script, encoding="utf-8")
    proc = subprocess.run([sys.executable, str(poc_path)], capture_output=True, text=True, timeout=40)
    assert proc.returncode == 0, proc.stderr
    assert "Source not found" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


# ============ vfix4 r2：独立审查阻塞 1/2/3 反例固化 ============

def test_bare_parameter_sql_taint_gate_rejects_as_candidate(tmp_path):
    """阻塞 1：def q(cur, sql): cur.execute(sql) 仅凭参数名不得确认。"""
    source = (
        "def q(cur, sql):\n"
        "    cur.execute(sql)\n"
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/sql_bare_param.py", source, line=2)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_java_file_path_traversal_not_confirmed_cross_language(tmp_path):
    """阻塞 2：Java new File("/base", name) 不得用 Python harness 确认。"""
    source = (
        "import java.io.File;\n"
        "import java.io.FileInputStream;\n"
        "public class A {\n"
        "  public void read(HttpServletRequest request) throws Exception {\n"
        '    String name = request.getParameter("name");\n'
        '    File f = new File("/base", name);\n'
        "    new FileInputStream(f).read();\n"
        "  }\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "path_traversal", "app/A.java", source, line=6)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_command_injection_shlex_quote_wrong_arg_does_not_block(tmp_path):
    """阻塞 3 反例 1：shlex.quote(path) 错作用对象不得阻断 os.system("echo " + user_cmd)。"""
    source = (
        "import os, shlex\n"
        "def run(path):\n"
        '    user_cmd = request.args.get("cmd")\n'
        "    safe = shlex.quote(path)\n"
        '    os.system("echo " + user_cmd)\n'
    )
    proc, _ = _run_template(tmp_path, "command_injection", "app/cmd_wrong_quote.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


def test_xss_js_string_brace_does_not_swallow_next_function_sanitizer(tmp_path):
    """阻塞 3 反例 2：JS 字符串 "{"/注释花括号不得把下一函数 safe/DOMPurify 纳入上下文。"""
    source = (
        "function render(el) {\n"
        '  const s = "{";\n'
        "  const userInput = req.query.q;\n"
        "  el.innerHTML = userInput;\n"
        "}\n"
        "function safe(x) {\n"
        "  return DOMPurify.sanitize(x);\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "xss", "app/xss_brace.js", source, line=4)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_explicit_user_source_python_sql_concat_confirmed_positive(tmp_path):
    """保持正向样本：显式用户源 + Python 目标函数拼接可因果确认。"""
    source = (
        "import sqlite3\n"
        "def get_user(conn):\n"
        "    cur = conn.cursor()\n"
        '    name = request.args.get("name")\n'
        "    cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
        "    return cur.fetchall()\n"
    )
    proc, _ = _run_template(tmp_path, "sql_injection", "app/sql_explicit.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout
    assert "TAINT_GATE_PROVEN" in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" not in proc.stdout, proc.stdout

def test_java_runtime_exec_argv_with_shell_not_mitigated(tmp_path):
    """终审阻塞 1：Runtime.exec(new String[]{"sh", "-c", cmd}) 不得判 argv 缓解。"""
    source = (
        "import java.io.IOException;\n"
        "public class Cmd {\n"
        "  public void run(HttpServletRequest req) throws IOException {\n"
        "    String cmd = req.getParameter(\"c\");\n"
        "    Runtime.getRuntime().exec(new String[]{\"sh\", \"-c\", cmd});\n"
        "  }\n"
        "}\n"
    )
    proc, _ = _run_template(tmp_path, "command_injection", "app/Cmd.java", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" not in proc.stdout, proc.stdout
    assert "STATIC_CANDIDATE_ONLY" in proc.stdout, proc.stdout


def test_constant_sanitizer_var_does_not_suppress_real_command_injection(tmp_path):
    """终审阻塞 2：shlex.quote('constant') 与 sink 无污点绑定，不得误判缓解。"""
    source = (
        "import os, shlex\n"
        "def run():\n"
        "    n = request.args.get('c')\n"
        "    safe = shlex.quote('constant')\n"
        "    os.system('echo ' + n + safe)\n"
    )
    proc, _ = _run_template(tmp_path, "command_injection", "app/cmd_const.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


def test_unrelated_traversal_replace_does_not_suppress_path_injection(tmp_path):
    """终审阻塞 3：无关变量的 '..'.replace(...) 不得误判路径缓解。"""
    source = (
        "import os\n"
        "def load(base_dir):\n"
        "    n = request.args.get('p')\n"
        "    log = '..'.replace('.', '')\n"
        "    path = os.path.join(base_dir, n)\n"
        "    with open(path) as f: return f.read()\n"
    )
    proc, _ = _run_template(tmp_path, "path_traversal", "app/path_unrel.py", source, line=5)
    assert proc.returncode == 0, proc.stderr
    assert "MITIGATION_BLOCKED" not in proc.stdout, proc.stdout
    assert "VULNERABILITY_CONFIRMED:" in proc.stdout, proc.stdout


def test_freetext_mitigation_marker_in_stdout_does_not_force_false_positive():
    """终审建议 1：目标函数 stdout 自由文本不得伪造结构化缓解标记。"""
    from app.services.agent.agents.verification import compute_verification_status
    attempt = {
        "success": True, "exit_code": 0, "fabricated": False,
        "static_evidence": False, "infra_error": False,
        "expected_nonce": "e2f4373ec4ca726bed5a295a60be5683",
        "proof_token": "SQL_POC_e2f4373ec4ca726bed5a295a60be5683",
        "template_kind": "target_causal",
        "nonce_provenance": "server_registered",
        "evidence_summary": (
            "mitigation_blocked: debug log\n"
            "VULNERABILITY_CONFIRMED: SQL side effect observed; "
            "proof_token=SQL_POC_e2f4373ec4ca726bed5a295a60be5683"
        ),
    }
    finding = {"file_path": "app/x.py", "line_start": 1, "vulnerability_type": "sql_injection"}
    status, verified, _ = compute_verification_status(finding, [attempt])
    assert status == "confirmed" and verified is True


# P0 信任边界：测试服务端登记的合成 nonce（仅服务端模板/历史加载路径登记）
from app.services.agent.agents.verification import _register_server_template_nonce as _reg_server_nonce
_reg_server_nonce("e2f4373ec4ca726bed5a295a60be5683", "SQL_POC_e2f4373ec4ca726bed5a295a60be5683", "target_causal")
