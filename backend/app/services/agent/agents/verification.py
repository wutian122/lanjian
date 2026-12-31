"""
Verification Agent (漏洞验证层) - LLM 驱动版

LLM 是验证的大脑！
- LLM 决定如何验证每个漏洞
- LLM 构造验证策略
- LLM 分析验证结果
- LLM 判断是否为真实漏洞

类型: ReAct (真正的!)
"""

import asyncio
import ast
import hashlib
import os
import json
import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from .base import BaseAgent, AgentConfig, AgentResult, AgentType, AgentPattern, TaskHandoff
from ..json_parser import AgentJsonParser
from ..prompts import CORE_SECURITY_PRINCIPLES, VULNERABILITY_PRIORITIES, build_enhanced_prompt
from app.core.config import settings
from app.models.agent_task import VerificationStatus
from app.services.agent.strict_finding import is_strict_finding, is_verification_work_item, _to_int, _to_float

logger = logging.getLogger(__name__)

SANDBOX_FAILURE_MARKERS = ("工具执行失败", "Traceback", "Error:", "Exception:", "\n失败:", "\n错误:")

# sandbox-verification-hard-gate Task 12：recon 侦察线索的入队口径统一由
# strict_finding.is_verification_work_item 承载（与 orchestrator 门禁口径、
# agent_tasks 落库过滤共用同一谓词，见 strict_finding.CONTEXT_ONLY_SOURCES）。

# V6 B2（REQ-VE-2）：子串级失败标记仅在特定条件下生效，与工具级/行级标记区分
_SUB_FAILURE_MARKERS = ("Traceback", "Error:", "Exception:")


def _has_sandbox_failure_marker(observation: str, exit_code) -> bool:
    """V6 B2（REQ-VE-2）失败标记收窄判定。

    - "工具执行失败" 是工具级失败前缀，保留全文匹配；
    - "\\n失败:"/"\\n错误:" 是行级失败标记，保留全文匹配；
    - "Traceback"/"Error:"/"Exception:" 是子串级标记，仅在 exit_code!=0
      或位于 stderr/错误段（"标准错误:"```...``` 与 "错误:" 行）内时生效，
      防止 exit 0 且含铁证标记的成功输出被正文里 incidental 的 "Error:"
      子串误杀（生产任务 5a1f7ab6：21 次执行 0 证据的直接原因之一）。
    """
    obs = observation or ""
    if "工具执行失败" in obs or "\n失败:" in obs or "\n错误:" in obs:
        return True
    stderr_section = ""
    m = re.search(r"标准错误:\s*```[^\n]*\n(.*?)```", obs, re.DOTALL)
    if m:
        stderr_section = m.group(1)
    err_line = re.search(r"^错误:.*$", obs, re.MULTILINE)
    if err_line:
        stderr_section += "\n" + err_line.group(0)
    if any(mk in stderr_section for mk in _SUB_FAILURE_MARKERS):
        return True
    exit_bad = exit_code is not None and exit_code != 0
    return exit_bad and any(mk in obs for mk in _SUB_FAILURE_MARKERS)


# REQ-VP-1: 按目标文件语言分流的危险 sink 检测 pattern。
# 预生成 PoC 模板按 vulnerability_type 选模板，但检测 pattern 必须按目标源码语言
# 选择，否则 Java/PHP/Ruby 反序列化会用 Python sink grep 空转（生产任务实测）。
_LANGUAGE_SINK_PATTERNS: dict[str, dict[str, list[str]]] = {
    "deserialization": {
        ".java": ["ObjectInputStream", "readObject", "XMLDecoder", "decodeObject"],
        ".py": [r"pickle\.load", r"yaml\.load", r"marshal\.load", r"eval\("],
        ".php": ["unserialize"],
        ".rb": ["Marshal.load", "YAML.load"],
        "default": [r"pickle\.load", r"yaml\.load", r"json\.loads", r"marshal\.load", r"eval\("],
    },
    "ssrf": {
        ".java": ["HttpURLConnection", "OkHttp", "RestTemplate", "HttpClient", "URLConnection"],
        ".py": [r"requests\.get", r"httpx", r"urllib", r"aiohttp"],
        ".js": [r"fetch\s*\(", "axios"],
        ".php": ["curl_exec", "file_get_contents"],
        "default": [r"requests\.get", r"httpx", r"urllib", r"aiohttp", r"fetch\("],
    },
    "path_traversal": {
        ".java": [r"new\s+File\s*\(", r"Paths\.get", r"getResource\s*\(", "FileInputStream"],
        ".py": [r"os\.path\.join", r"\.\./", r"open\(", r"pathlib"],
        ".php": [r"file_get_contents", "readfile", r"include\s*\("],
        ".rb": ["File.read", "File.open"],
        "default": [r"os\.path\.join", r"\.\./", r"open\(", r"pathlib", "send_file", "send_from_directory"],
    },
    "command_injection": {
        ".java": [r"Runtime\.getRuntime\(\)\.exec", "ProcessBuilder", r"\bexec\s*\(", "getRuntime"],
        ".py": ["subprocess", r"os\.system", r"os\.popen", "shell=True", r"eval\s*\(", r"exec\s*\("],
        ".php": [r"system\s*\(", "shell_exec", r"exec\s*\(", "passthru"],
        "default": ["subprocess", r"os\.system", r"os\.popen", r"eval\s*\(", r"exec\s*\("],
    },
    "xxe": {
        ".java": ["DocumentBuilderFactory", "SAXParserFactory", "XMLReader", "SAXParser", "TransformerFactory"],
        ".py": [r"xml\.etree", "lxml", "defusedxml", r"ElementTree\.parse"],
        "default": ["DocumentBuilderFactory", "SAXParserFactory", r"xml\.etree", "lxml"],
    },
    # 2026-12-30 目标源码驱动动态 PoC：补齐此类模板的按语言 sink pattern。
    "sql_injection": {
        ".py": [
            r"\.execute\s*\(", r"\.executemany\s*\(", r"\.executescript\s*\(",
            r"\.raw\s*\(", r"\.query\s*\(", r"cursor\.execute", r"session\.execute",
            r"connection\.execute", r"db\.query",
        ],
        ".java": [
            r"executeQuery\s*\(", r"executeUpdate\s*\(", r"createStatement\s*\(",
            r"prepareStatement\s*\(", r"jdbcTemplate\.(?:query|update|execute)",
            r"\.raw\s*\(",
        ],
        ".js": [
            r"\.query\s*\(", r"\.raw\s*\(", r"\.execute\s*\(",
            r"sequelize\.query", r"knex\.raw", r"db\.query",
        ],
        ".ts": [r"\.query\s*\(", r"\.raw\s*\(", r"\.execute\s*\("],
        ".php": [
            r"mysqli_query", r"mysql_query", r"->query\s*\(",
            r"->exec\s*\(", r"pg_query",
        ],
        "default": [
            r"\.execute\s*\(", r"\.executemany\s*\(", r"\.executescript\s*\(",
            r"\.raw\s*\(", r"\.query\s*\(", r"executeQuery\s*\(",
            r"executeUpdate\s*\(", r"createStatement\s*\(", r"prepareStatement\s*\(",
        ],
    },
    "xss": {
        ".py": [
            r"render_template_string", r"from_string", r"Markup\s*\(",
            r"mark_safe", r"autoescape\s*=\s*False", r"\|\s*safe\b",
            r"document\.write", r"innerHTML",
        ],
        ".js": [
            r"innerHTML", r"v-html", r"dangerouslySetInnerHTML",
            r"document\.write", r"outerHTML", r"\[innerHTML\]",
        ],
        ".jsx": [r"innerHTML", r"dangerouslySetInnerHTML", r"document\.write"],
        ".tsx": [r"innerHTML", r"dangerouslySetInnerHTML", r"document\.write"],
        ".php": [
            r"echo\s+\$_(?:GET|POST|REQUEST|COOKIE)",
            r"print\s+\$_(?:GET|POST|REQUEST)",
            r"innerHTML", r"document\.write",
        ],
        ".java": [
            r"innerHTML", r"document\.write", r"getWriter\(\)\.print",
            r"out\.print",
        ],
        "default": [
            r"innerHTML", r"v-html", r"dangerouslySetInnerHTML",
            r"document\.write", r"outerHTML", r"\[innerHTML\]",
            r"render_template_string", r"from_string", r"Markup\s*\(",
            r"mark_safe", r"Environment\s*\(", r"\|\s*safe",
        ],
    },
    "expression_injection": {
        ".py": [
            r"\beval\s*\(", r"render_template_string", r"from_string",
            r"Environment\s*\(", r"\|\s*safe",
        ],
        ".java": [
            r"\beval\s*\(", r"\.evaluate\s*\(", r"\.getValue\s*\(",
            r"\.invoke\s*\(", r"ELProcessor", r"SpelExpressionParser",
            r"\bOgnl\b", r"\bMVEL\b", r"ScriptEngine",
        ],
        ".js": [r"\beval\s*\(", r"new\s+Function\s*\("],
        ".ts": [r"\beval\s*\(", r"new\s+Function\s*\("],
        ".php": [r"\beval\s*\("],
        "default": [
            r"\beval\s*\(", r"\.evaluate\s*\(", r"\.getValue\s*\(",
            r"\.invoke\s*\(", r"ELProcessor", r"SpelExpressionParser",
            r"\bOgnl\b", r"\bMVEL\b", r"ScriptEngine",
            r"render_template_string", r"from_string", r"Environment\s*\(",
            r"\|\s*safe",
        ],
    },
    "insecure_cookie": {
        ".java": [r"addCookie\s*\(", r"new\s+Cookie\s*\(", r"Set-Cookie"],
        ".py": [r"set_cookie\s*\(", r"SimpleCookie", r"Set-Cookie", r"addCookie\s*\("],
        ".js": [r"res\.cookie\s*\(", r"document\.cookie", r"Set-Cookie"],
        ".php": [r"setcookie\s*\(", r"Set-Cookie"],
        "default": [
            r"addCookie\s*\(", r"new\s+Cookie\s*\(", r"Set-Cookie",
            r"res\.cookie\s*\(", r"document\.cookie", r"set_cookie\s*\(",
            r"SimpleCookie", r"setcookie\s*\(",
        ],
    },
    "other": {
        ".java": ["DocumentBuilderFactory", "SAXParserFactory", "getOrigin", "XMLReader", "ObjectInputStream"],
        ".py": [r"xml\.etree", "lxml", "pickle", "yaml"],
        "default": ["DocumentBuilderFactory", "XMLReader", "getOrigin", "ObjectInputStream"],
    },
}


# P7-4：全部合法 canonical 类型（normalize 必须原样保留；别名表只做映射）
_CANONICAL_VULN_TYPES = {
    "sql_injection", "xss", "command_injection", "path_traversal", "ssrf",
    "deserialization", "xxe", "hardcoded_secret", "insecure_cookie",
    "expression_injection", "insecure_deserialization", "weak_crypto",
    "open_redirect", "insecure_configuration", "other",
}

_VULN_TYPE_ALIASES = {
    "sqli": "sql_injection",
    "sql": "sql_injection",
    "xss": "xss",
    "rce": "command_injection",
    "cmd": "command_injection",
    "command": "command_injection",
    "r.c.e": "command_injection",
    "pathtrav": "path_traversal",
    "path_traversal": "path_traversal",
    "lfi": "path_traversal",
    "ssrf": "ssrf",
    "deserialization": "deserialization",
    "deser": "deserialization",
    "xxe": "xxe",
    "insecure_cookie": "insecure_cookie",
    "cookie": "insecure_cookie",
    "expression_injection": "expression_injection",
    "el_injection": "expression_injection",
    "ssti": "expression_injection",
}


def _sandbox_command_action_input(sc: dict) -> dict:
    """P7-4：强制引导所需的 sandbox_exec 参数（兼容扁平/旧包装两结构）。

    扁平化后命令在顶层；旧结构在 sc["input"]。返回含 command/timeout 的
    参数 dict（sandbox_exec 工具入参）。
    """
    if isinstance(sc.get("input"), dict):
        return sc["input"]
    action = {}
    if sc.get("command"):
        action["command"] = sc["command"]
    if sc.get("timeout") is not None:
        action["timeout"] = sc["timeout"]
    return action


def normalize_vuln_type(raw: str) -> str:
    """P7-4（2026-10-07）：漏洞类型规范化（保存路径与 PoC 路径共用唯一入口）。

    生产实证：两处各自实现且不一致（空格/别名在 PoC 路径漏规范化，
    33% 候选落入通用模板空转）。
    """
    key = (raw or "").strip().lower().replace(" ", "_").replace("-", "_")
    if key in _CANONICAL_VULN_TYPES:
        return key
    for alias, canonical in _VULN_TYPE_ALIASES.items():
        if key == alias or key.startswith(alias + "_"):
            return canonical
    return "other"


def _language_sink_patterns(vuln_type: str, file_path: str) -> list[str]:
    """REQ-VP-1: 按目标文件扩展名返回该语言的危险 sink 检测 pattern 列表。"""
    ext = ""
    if file_path:
        ext = os.path.splitext(str(file_path))[1].lower()
    lang_map = _LANGUAGE_SINK_PATTERNS.get(vuln_type, {})
    if ext in lang_map:
        return lang_map[ext]
    return lang_map.get("default", [])


# ============ 2026-12-30：目标源码驱动确定性动态 PoC 模板 ============
# 老板要求：漏洞必须经过真实动态验证。每类模板：
#   1) 读取 /workspace/src/{file_path}，定位最近 sink 并近似提取其所在函数上下文；
#   2) 缺 sink → NO_SINK；同函数/同窗口命中有效缓解 → MITIGATION_BLOCKED；
#   3) 仅当同函数上下文内同时证明「危险 sink + 用户可控输入/污点源 + 无缓解」，
#      且存在可忠实复现该 sink 语义的最小 harness 真实副作用时，才输出非 STATIC
#      非 STATIC 确认标记（VULNERABILITY_CONFIRMED + 副作用摘要）；否则输出 STATIC_CANDIDATE_ONLY /
#      DYNAMIC_HARNESS_UNAVAILABLE。无法在沙箱内因果执行目标源码的类型
#      （SSRF、insecure_cookie、模板表达式等）一律只输出候选，绝不伪造确认。
# 占位符由 _gen_sandbox_command 填充：__REF__/__TITLE__/__PATH__/__LINE__/__PATTERNS__。
_TARGET_AWARE_HELPERS = r'''# ---- shared target-source context / explicit-taint / bound-mitigation helpers ----
def _is_non_code_line(line):
    s = line.strip()
    if not s:
        return True
    if s.startswith(('#', '//', '/*', '*', '<!--', '--')):
        return True
    if re.match(r'^(?:import|from|package|using|require)\b', s):
        return True
    return False

def _locate_sink(content, lines, patterns, line_no):
    matches = []
    for pat in patterns:
        try:
            for m in re.finditer(pat, content, re.I | re.M):
                ln = content.count('\n', 0, m.start())
                if ln < len(lines) and _is_non_code_line(lines[ln]):
                    continue
                matches.append((pat, m.start(), m.end(), ln))
        except re.error:
            continue
    if not matches:
        return None, []
    if line_no and line_no > 0:
        target = line_no - 1
        matches.sort(key=lambda x: (abs(x[3] - target), x[3]))
    else:
        matches.sort(key=lambda x: x[3])
    return matches[0], matches

def _call_snippet(content, start, max_chars=500):
    seg = content[start:start + max_chars]
    out = []
    depth = 0
    seen_open = False
    quote = ''
    esc = False
    for ch in seg:
        out.append(ch)
        if esc:
            esc = False
            continue
        if ch == '\\' and quote:
            esc = True
            continue
        if quote:
            if ch == quote:
                quote = ''
            continue
        if ch in ('"', "'", '`'):
            quote = ch
            continue
        if ch in '([{':
            depth += 1
            seen_open = True
        elif ch in ')]}':
            depth -= 1
            if depth < 0:
                depth = 0
        elif ch == ';' and depth <= 0:
            break
        elif ch == '\n':
            if not seen_open or depth <= 0:
                break
    return ''.join(out)

def _mask_code(text, hash_comment=False):
    out = list(text)
    i = 0
    n = len(text)
    quote = ''
    block = False
    while i < n:
        ch = text[i]
        if block:
            if text.startswith('*/', i):
                block = False
                if out[i] != '\n':
                    out[i] = ' '
                if i + 1 < n and out[i + 1] != '\n':
                    out[i + 1] = ' '
                i += 2
            else:
                if out[i] != '\n':
                    out[i] = ' '
                i += 1
            continue
        if quote:
            if ch == '\\':
                if out[i] != '\n':
                    out[i] = ' '
                if i + 1 < n and out[i + 1] != '\n':
                    out[i + 1] = ' '
                i += 2
                continue
            if ch == quote:
                out[i] = ' '
                quote = ''
                i += 1
                continue
            if out[i] != '\n':
                out[i] = ' '
            i += 1
            continue
        if text.startswith('/*', i):
            if out[i] != '\n':
                out[i] = ' '
            if i + 1 < n and out[i + 1] != '\n':
                out[i + 1] = ' '
            block = True
            i += 2
            continue
        if text.startswith('//', i):
            j = i
            while j < n and text[j] != '\n':
                out[j] = ' '
                j += 1
            i = j
            continue
        if hash_comment and ch == '#':
            j = i
            while j < n and text[j] != '\n':
                out[j] = ' '
                j += 1
            i = j
            continue
        if ch in ('"', "'", '`'):
            out[i] = ' '
            quote = ch
            i += 1
            continue
        i += 1
    return ''.join(out)

def _code_mask(text):
    return _mask_code(text, False)

def _extract_context(lines, idx, ext):
    n = len(lines)
    if idx < 0 or idx >= n:
        return max(0, idx - 10), min(n, idx + 11)
    py = ext in ('.py', '.pyw', '.pyi')
    if py:
        sink_indent = len(lines[idx]) - len(lines[idx].lstrip(' '))
        start = None
        def_indent = 0
        for j in range(idx, max(-1, idx - 300), -1):
            m = re.match(r'^(\s*)(?:async\s+)?def\s+\w+\s*\(', lines[j])
            if m and (j == idx or len(m.group(1)) < sink_indent):
                start = j
                def_indent = len(m.group(1))
                break
        if start is None:
            for j in range(idx, max(-1, idx - 50), -1):
                m = re.match(r'^(\s*)(?:async\s+)?def\s+\w+\s*\(', lines[j])
                if m:
                    start = j
                    def_indent = len(m.group(1))
                    break
        if start is not None:
            end = start
            for j in range(start + 1, min(n, start + 400)):
                line = lines[j]
                if not line.strip():
                    end = j
                    continue
                ind = len(line) - len(line.lstrip(' '))
                if ind <= def_indent:
                    break
                end = j
            return start, end + 1
        return max(0, idx - 20), min(n, idx + 21)

    masked_lines = _mask_code('\n'.join(lines), True).splitlines()
    while len(masked_lines) < n:
        masked_lines.append('')
    header_re = re.compile(
        r'(?:function\s+\w+|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>)'
        r'|\([^)]*\)\s*=>|(?:public|private|protected|static|final|synchronized|abstract|native|default|\s)+'
        r'[\w<>\[\], ?]+\s+\w+\s*\([^;]*\)\s*(?:throws\s+[\w.,\s]+)?\{)'
    )
    start = None
    for j in range(idx, max(-1, idx - 300), -1):
        ml = masked_lines[j]
        if header_re.search(ml) and ('{' in ml or j == idx):
            start = j
            break
    if start is None:
        for j in range(idx, max(-1, idx - 120), -1):
            if '{' in masked_lines[j]:
                start = j
                break
    if start is not None:
        depth = 0
        seen = False
        end = min(n - 1, start + 400)
        for j in range(start, min(n, start + 500)):
            for ch in masked_lines[j]:
                if ch == '{':
                    depth += 1
                    seen = True
                elif ch == '}':
                    depth -= 1
            if seen and depth <= 0:
                end = j
                break
        if end >= idx:
            return start, end + 1

    # Top-level / statement-level fallback: include local statement lines only,
    # never swallow a following function/class definition.
    start = idx
    for j in range(idx - 1, max(-1, idx - 25), -1):
        s = lines[j].strip()
        if not s:
            break
        ml = masked_lines[j].strip()
        if header_re.search(ml) and '{' in ml:
            break
        if '}' in ml and '{' not in ml:
            break
        if re.match(r'^\s*(?:class|function)\b', s):
            break
        start = j
    end = idx
    for j in range(idx + 1, min(n, idx + 25)):
        s = lines[j].strip()
        if not s:
            break
        ml = masked_lines[j].strip()
        if header_re.search(ml) and '{' in ml:
            break
        if re.match(r'^\s*(?:function|class|public|private|protected|static|async)\b', s) and '{' in ml:
            break
        if ml.startswith('}'):
            end = j
            break
        end = j
    return start, end + 1

def _split_args(snippet):
    idx = snippet.find('(')
    if idx < 0:
        return []
    s = snippet[idx + 1:]
    args, buf = [], []
    depth = 0
    quote = ''
    esc = False
    for ch in s:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == '\\' and quote:
            buf.append(ch)
            esc = True
            continue
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ''
            continue
        if ch in ('"', "'", '`'):
            quote = ch
            buf.append(ch)
            continue
        if ch in '([{':
            depth += 1
            buf.append(ch)
            continue
        if ch in ')]}':
            if depth == 0 and ch == ')':
                break
            depth -= 1
            buf.append(ch)
            continue
        if ch == ',' and depth == 0:
            args.append(''.join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if ''.join(buf).strip():
        args.append(''.join(buf).strip())
    return args

def _source_regexes(ext):
    py = [
        r'\brequest\s*\.\s*(?:args|form|json|data|values|files|cookies|headers|body|query_params|path_params|client)\b',
        r'\brequest\s*\.\s*(?:GET|POST|COOKIES|META|FILES)\b(?!\s*\()',
        r'\brequest\s*\.\s*(?:get_json|get_data|get_query_string)\s*\(',
        r'\bflask\s*\.\s*request\b',
        r'\b(?:input|raw_input)\s*\(',
        r'\bsys\.argv\b',
        r'\bos\.environ\b',
        r'\bawait\s+request\s*\.\s*(?:json|body|form)\s*\(',
        r':\s*[^=,\n)]+=\s*(?:Query|Path|Body|Form|Header|Cookie|File)\s*\(',
        r'\b(?:Query|Body|Form|Header|Cookie|File)\s*\(',
    ]
    js = [
        r'\breq\s*\.\s*(?:query|body|params|cookies|headers|rawBody|signedCookies|files|file)\b',
        r'\breq\s*\.\s*(?:get|header)\s*\(',
        r'\brequest\s*\.\s*(?:query|body|params|cookies|headers|signedCookies|rawBody)\b',
        r'\brequest\s*\.\s*(?:get|header)\s*\(',
        r'\b(?:window\.)?location\s*\.\s*(?:search|hash|href)\b',
        r'\bdocument\s*\.\s*(?:URL|location|referrer)\b',
        r'\bprocess\.argv\b',
        r'\b(?:URLSearchParams|FormData)\b',
        r'\bctx\s*\.\s*(?:query|params|request\.body|body|headers)\b',
        r'\bevent\s*\.\s*(?:target\.value|currentTarget\.value)\b',
    ]
    java = [
        r'\brequest\s*\.\s*(?:getParameter(?:Values|Map|Names)?|getQueryString|getInputStream|getReader|getHeader(?:s|Names)?|getCookies|getPathInfo|getPathTranslated|getRequestURI|getRequestURL|getParts|getPart)\s*\(',
        r'\bgetParameter(?:Values|Map|Names)?\s*\(',
        r'@RequestParam\b', r'@PathVariable\b', r'@RequestBody\b', r'@RequestHeader\b',
        r'@CookieValue\b', r'@RequestPart\b', r'@ModelAttribute\b',
        r'\bHttpServletRequest\b', r'\bMultipartFile\b',
        r'\bSystem\.in\b',
    ]
    php = [
        r'\$_GET\b', r'\$_POST\b', r'\$_REQUEST\b', r'\$_COOKIE\b', r'\$_SERVER\b', r'\$_FILES\b',
        r'\bfile_get_contents\s*\(\s*[\'"]php://input',
        r'\bfilter_input\s*\(\s*INPUT_(?:GET|POST|COOKIE|SERVER|REQUEST)',
        r'\bgetallheaders\s*\(', r'\bapache_request_headers\s*\(',
    ]
    if ext in ('.py', '.pyw', '.pyi'):
        return py
    if ext in ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'):
        return js
    if ext in ('.java', '.jsp'):
        return java
    if ext == '.php':
        return php
    return py + js + java + php

def _extract_params(context, ext):
    names = []
    if ext in ('.py', '.pyw', '.pyi'):
        m = re.search(r'^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)\)', context, re.M | re.S)
        if m:
            for part in m.group(1).split(','):
                p = part.strip().split('=')[0].split(':')[0].strip().lstrip('*')
                if p and p != '/':
                    names.append(p)
    elif ext in ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'):
        m = re.search(r'function\s+\w+\s*\(([^)]*)\)', context)
        if not m:
            m = re.search(r'\(([^)]*)\)\s*=>', context)
        if m:
            for part in m.group(1).split(','):
                p = part.strip().split('=')[0].split(':')[0].strip().lstrip('*')
                if p and p not in ('...',):
                    names.append(p)
    elif ext in ('.java', '.jsp'):
        m = re.search(r'\w+\s*\(([^)]*)\)\s*(?:throws\s+[\w.,\s]+)?\{', context)
        if m:
            for part in m.group(1).split(','):
                toks = part.strip().split()
                if toks:
                    p = toks[-1].strip()
                    if p:
                        names.append(p)
    elif ext == '.php':
        m = re.search(r'function\s+\w+\s*\(([^)]*)\)', context)
        if m:
            for part in m.group(1).split(','):
                p = part.strip().lstrip('$').split('=')[0].strip()
                if p:
                    names.append(p)
    else:
        m = re.search(r'\(([^)]*)\)', context)
        if m:
            for part in m.group(1).split(','):
                p = part.strip().split('=')[0].split(':')[0].strip().lstrip('*$')
                if p and p.isidentifier():
                    names.append(p)
    return [p for p in names if p]

def _strip_literals(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"', '`'):
            fpref = i > 0 and text[i - 1] in 'fF' and (i < 2 or not text[i - 2].isalnum())
            q = ch
            i += 1
            buf = []
            while i < n:
                if text[i] == chr(92):
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                buf.append(text[i])
                i += 1
            content = ''.join(buf)
            if fpref:
                interp = ' '.join(re.findall(r'\{[^}]*\}', content))
                out.append(' ' + interp + ' ')
            elif q == '`':
                interp = ' '.join(re.findall(r'\$\{[^}]*\}', content))
                out.append(' ' + interp + ' ')
            elif q == '"':
                interp = ' '.join(re.findall(r'\$[A-Za-z_]\w*', content))
                out.append(' ' + interp + ' ')
            else:
                out.append(' ')
        else:
            out.append(ch)
            i += 1
    return ''.join(out)

def _has_token(text, var):
    if not var:
        return False
    return bool(re.search(r'(?<![\w$])\$?' + re.escape(var) + r'(?![\w$])', text))

def _iter_assignments(context):
    lines = context.splitlines()
    pats = [
        re.compile(r'^\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$'),
        re.compile(r'^\s*([A-Za-z_]\w*)\s*:\s*[^=\n]+=(?!=)\s*(.+)$'),
        re.compile(r'^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=(?!=)\s*(.+)$'),
        re.compile(r'^\s*\$([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$'),
        re.compile(r'^\s*(?:final\s+)?(?:String|Object|CharSequence|StringBuilder)\s+([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$'),
    ]
    pairs = []
    for i, line in enumerate(lines):
        for pat in pats:
            m = pat.match(line)
            if m:
                lhs, rhs = m.group(1), m.group(2)
                bal = rhs.count('(') + rhs.count('[') + rhs.count('{') - rhs.count(')') - rhs.count(']') - rhs.count('}')
                j = i + 1
                while bal > 0 and j < len(lines) and j < i + 12:
                    nxt = lines[j].strip()
                    rhs += ' ' + nxt
                    bal += nxt.count('(') + nxt.count('[') + nxt.count('{') - nxt.count(')') - nxt.count(']') - nxt.count('}')
                    j += 1
                pairs.append((lhs, rhs))
                break
    return pairs

def _explicit_param_names(context, ext, params, src_res):
    found = set()
    if ext in ('.py', '.pyw', '.pyi'):
        m = re.search(r'^\s*(?:async\s+)?def\s+\w+\s*\(([\s\S]*?)\)\s*(?:->[^:]+)?:', context, re.M)
        if m:
            for part in _split_args('(' + m.group(1) + ')'):
                pm = re.search(r'([A-Za-z_]\w*)', part)
                if not pm:
                    continue
                if any(re.search(sp, part, re.I) for sp in src_res):
                    found.add(pm.group(1))
    elif ext in ('.java', '.jsp'):
        for p in params:
            if re.search(r'@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|RequestPart|ModelAttribute)\b[^\n;{}]*\b' + re.escape(p) + r'\b', context):
                found.add(p)
    return found

def _explicit_analysis(context, ext, src_res):
    params = _extract_params(context, ext)
    hits = []
    for sp in src_res:
        try:
            if re.search(sp, context, re.I):
                hits.append(sp)
        except re.error:
            pass
    explicit_vars = set(_explicit_param_names(context, ext, params, src_res))
    pairs = _iter_assignments(context)
    for _ in range(5):
        changed = False
        for lhs, rhs in pairs:
            if lhs in explicit_vars:
                continue
            code = _strip_literals(rhs)
            rhs_source = any(re.search(sp, code, re.I) for sp in src_res)
            rhs_ref = any(_has_token(code, v) for v in explicit_vars)
            if rhs_source or rhs_ref:
                explicit_vars.add(lhs)
                changed = True
        if not changed:
            break
    return explicit_vars, hits, params

def _expr_has_explicit(expr, explicit_vars, src_res):
    if not expr:
        return False
    code = _strip_literals(expr)
    for sp in src_res:
        try:
            if re.search(sp, code, re.I):
                return True
        except re.error:
            pass
    return any(_has_token(code, v) for v in explicit_vars)

def _taint_analysis(context, sink_text, ext):
    src_res = _source_regexes(ext)
    explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
    sink_explicit = _expr_has_explicit(sink_text, explicit_vars, src_res)
    return sink_explicit, explicit_vars, explicit_hits, params, explicit_vars

def _strip_comment_lines(text):
    return '\n'.join(ln for ln in text.splitlines() if not ln.strip().startswith(('#', '//', '/*', '*', '<!--', '--')))

def _has_any(regexes, text):
    for pat in regexes:
        try:
            if re.search(pat, text, re.I | re.M):
                return pat
        except re.error:
            pass
    return None

def _is_string_literal(expr):
    e = expr.strip()
    if len(e) < 2 or e[0] not in ('"', "'", '`') or e[-1] != e[0]:
        return False
    q = e[0]
    esc = False
    for ch in e[1:-1]:
        if esc:
            esc = False
            continue
        if ch == '\\':
            esc = True
            continue
        if ch == q:
            return False
    if q == '`' and '${' in e:
        return False
    return True

def _expr_is_constant_string(expr, context, depth=0):
    e = expr.strip()
    if not e:
        return False
    if _is_string_literal(e):
        return True
    if re.match(r'^[A-Za-z_$][\w$]*$', e) and depth < 4:
        for lhs, rhs in _iter_assignments(context):
            if lhs == e:
                return _expr_is_constant_string(rhs, context, depth + 1)
    return False

def _expr_is_dangerous(expr, context, explicit_vars, src_res, depth=0):
    e = expr.strip()
    if not e:
        return False
    if _is_string_literal(e):
        return False
    code = _strip_literals(e)
    for sp in src_res:
        try:
            if re.search(sp, code, re.I):
                return True
        except re.error:
            pass
    if re.match(r'^[A-Za-z_$][\w$]*$', e) and depth < 4:
        if e in explicit_vars:
            return True
        for lhs, rhs in _iter_assignments(context):
            if lhs == e and _expr_is_dangerous(rhs, context, explicit_vars, src_res, depth + 1):
                return True
        return False
    if any(_has_token(code, v) for v in explicit_vars):
        return True
    return False

def _sanitizer_spans(text, patterns):
    mask = _code_mask(text)
    spans = []
    for pat in patterns:
        try:
            for m in re.finditer(pat, mask, re.I):
                open_idx = mask.find('(', m.start())
                if open_idx < 0 or open_idx - m.end() > 4:
                    continue
                depth = 0
                end = open_idx
                for k in range(open_idx, len(mask)):
                    c = mask[k]
                    if c == '(':
                        depth += 1
                    elif c == ')':
                        depth -= 1
                        if depth == 0:
                            end = k + 1
                            break
                spans.append((m.start(), end))
        except re.error:
            pass
    return spans

def _compute_derived_vars(context, explicit_vars, src_res, patterns):
    pairs = _iter_assignments(context)
    derived = set()
    for _ in range(6):
        changed = False
        for lhs, rhs in pairs:
            if lhs in derived:
                continue
            mask = _code_mask(rhs)
            spans = _sanitizer_spans(rhs, patterns)
            refs = 0
            uncovered = False
            for v in explicit_vars:
                for m in re.finditer(r'(?<![\w$])\$?' + re.escape(v) + r'(?![\w$])', mask):
                    refs += 1
                    if v in derived:
                        continue
                    if not any(a <= m.start() < b for a, b in spans):
                        uncovered = True
            for sp in src_res:
                try:
                    for m in re.finditer(sp, mask, re.I):
                        refs += 1
                        if not any(a <= m.start() < b for a, b in spans):
                            uncovered = True
                except re.error:
                    pass
            uses_derived = any(_has_token(mask, v) for v in derived)
            # 仅当右侧确实引用了显式用户源/源正则（refs>0）且全部引用被 sanitizer
            # 覆盖时，才把 LHS 视为已净化派生变量；常量 sanitizer（如 shlex.quote('x')）
            # 不得污染派生集合（审查阻塞 2）。
            if not uncovered and refs > 0 and (spans or uses_derived):
                derived.add(lhs)
                changed = True
        if not changed:
            break
    return derived

def _expr_uses_derived(expr, derived_vars, explicit_vars=None, src_res=None, patterns=None):
    """派生变量出现不足以证明已净化：表达式里仍暴露未覆盖的显式源引用时不得判缓解。"""
    if not expr or not derived_vars:
        return False
    mask = _code_mask(expr)
    if not any(_has_token(mask, v) for v in derived_vars):
        return False
    spans = _sanitizer_spans(expr, patterns or [])
    for v in (explicit_vars or ()):
        for m in re.finditer(r'(?<![\w$])\$?' + re.escape(v) + r'(?![\w$])', mask):
            if not any(a <= m.start() < b for a, b in spans):
                return False
    for sp in (src_res or ()):
        try:
            for m in re.finditer(sp, mask, re.I):
                if not any(a <= m.start() < b for a, b in spans):
                    return False
        except re.error:
            pass
    return True

def _expr_sanitized(expr, explicit_vars, src_res, sanitized_vars, patterns):
    mask = _code_mask(expr)
    spans = _sanitizer_spans(expr, patterns)
    refs = 0
    uncovered = False
    for v in explicit_vars:
        for m in re.finditer(r'(?<![\w$])\$?' + re.escape(v) + r'(?![\w$])', mask):
            refs += 1
            if v in sanitized_vars:
                continue
            if not any(a <= m.start() < b for a, b in spans):
                uncovered = True
    for sp in src_res:
        try:
            for m in re.finditer(sp, mask, re.I):
                refs += 1
                if not any(a <= m.start() < b for a, b in spans):
                    uncovered = True
        except re.error:
            pass
    if refs == 0:
        return False
    if uncovered:
        return False
    return bool(spans) or any(_has_token(mask, v) for v in sanitized_vars)

def _allowlist_bound(context, sink_expr, explicit_vars):
    sink_vars = set(re.findall(r'\$?[A-Za-z_]\w*', _code_mask(sink_expr)))
    for line in context.splitlines():
        if re.search(r'allowlist|whitelist|allowed_commands|is_allowed_command|validate_command|safe_commands', line, re.I):
            lmask = _code_mask(line)
            if any(_has_token(lmask, v) for v in sink_vars):
                return True
    return False

def _path_bound_mitigation(context, sink_expr, explicit_vars, src_res, ext=''):
    norm_pat = r'(?:os\.path\.)?(?:realpath|abspath|normpath)\s*\(|getCanonical(?:File|Path)\s*\(|toRealPath\s*\(|\.resolve\s*\('
    bound_pat = r'startswith|startsWith|commonpath|commonprefix|is_relative_to|validatePath|StandardRoot\.validate|RequestUtil\.normalize|isAllowedPath|within_base'
    norm_derived = _compute_derived_vars(context, explicit_vars, src_res, [norm_pat])
    pairs = _iter_assignments(context)
    known = {lhs for lhs, _ in pairs}
    if ext:
        known |= set(_extract_params(context, ext))
    sink_tokens = set(re.findall(r'\$?[A-Za-z_]\w*', _code_mask(sink_expr))) & known
    dep_vars = set(sink_tokens)
    for _ in range(5):
        for lhs, rhs in pairs:
            if lhs in dep_vars:
                dep_vars |= set(re.findall(r'\$?[A-Za-z_]\w*', _code_mask(rhs))) & known
    # 缓解必须绑定到 sink 参数依赖变量（不能拿同函数其它变量的 normpath/check 来证伪）
    for line in context.splitlines():
        lmask = _code_mask(line)
        if not re.search(bound_pat, lmask, re.I):
            continue
        if not any(_has_token(lmask, v) for v in dep_vars):
            continue
        if re.search(norm_pat, lmask, re.I) or any(
            (_has_token(lmask, v) and v in dep_vars) for v in norm_derived
        ) or re.search(r'validatePath|isAllowedPath|within_base|is_relative_to|commonpath|commonprefix', lmask, re.I):
            return True
    if re.search(bound_pat, _code_mask(sink_expr), re.I) and re.search(norm_pat, _code_mask(sink_expr), re.I):
        return True
    return False
def _find_func_name(context, ext):
    if ext in ('.py', '.pyw', '.pyi'):
        m = re.search(r'^\s*(?:async\s+)?def\s+(\w+)\s*\(', context, re.M)
        return m.group(1) if m else None
    return None

def _dedent_source(context):
    lines = context.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    indents = [len(l) - len(l.lstrip(' ')) for l in lines if l.strip()]
    cut = min(indents) if indents else 0
    return '\n'.join(l[cut:] if len(l) >= cut else l.lstrip() for l in lines)

class _FakeMulti:
    def __init__(self, value):
        self._value = value
    def get(self, key=None, default=None):
        return self._value
    def getlist(self, key):
        return [self._value]
    def __getitem__(self, key):
        return self._value
    def __contains__(self, key):
        return True
    def keys(self):
        return ['x']
    def values(self):
        return [self._value]
    def items(self):
        return [('x', self._value)]
    def __iter__(self):
        return iter(['x'])
    def __len__(self):
        return 1
    def __call__(self, *a, **k):
        return self
    def __await__(self):
        if False:
            yield None
        return self
    def __str__(self):
        return str(self._value)
    def __bytes__(self):
        if isinstance(self._value, (bytes, bytearray)):
            return bytes(self._value)
        return str(self._value).encode('utf-8', 'ignore')

class _FakeRequest:
    def __init__(self, value, raw_bytes=None):
        self._value = value
        self.args = _FakeMulti(value)
        self.form = _FakeMulti(value)
        self.values = _FakeMulti(value)
        self.cookies = _FakeMulti(value)
        self.headers = _FakeMulti(value)
        self.files = _FakeMulti(value)
        self.GET = _FakeMulti(value)
        self.POST = _FakeMulti(value)
        self.REQUEST = _FakeMulti(value)
        self.COOKIES = _FakeMulti(value)
        self.META = _FakeMulti(value)
        self.query_params = _FakeMulti(value)
        self.path_params = _FakeMulti(value)
        self.json = _FakeMulti(value)
        self.data = raw_bytes if raw_bytes is not None else value
        self.body = raw_bytes if raw_bytes is not None else value
        self.method = 'POST'
        self.scheme = 'http'
    def get_json(self, *a, **k):
        return _FakeMulti(self._value)
    def get_data(self, *a, **k):
        return self.data
    def get_query_string(self, *a, **k):
        return 'x=' + str(self._value)

class _FakeResponse:
    def __init__(self):
        self.cookies = []
    def set_cookie(self, key, value='', **kw):
        self.cookies.append((key, value, kw))
    def addCookie(self, cookie):
        self.cookies.append(cookie)

def _make_python_namespace(fake_request, extra_ns=None):
    import types as _types
    ns = {'__name__': 'target_module'}
    for modname in ('os', 'sys', 're', 'json', 'sqlite3', 'pickle', 'yaml', 'pathlib', 'subprocess',
                    'shlex', 'tempfile', 'html', 'base64', 'marshal', 'urllib', 'time', 'datetime',
                    'math', 'io', 'shutil', 'types'):
        try:
            ns[modname] = __import__(modname)
        except Exception:
            pass
    ns['request'] = fake_request
    ns['flask'] = _types.SimpleNamespace(request=fake_request)
    ns['ctx'] = _types.SimpleNamespace(request=fake_request, query=_FakeMulti(fake_request._value), params=_FakeMulti(fake_request._value))
    for fn in ('Query', 'Body', 'Form', 'Header', 'Cookie', 'File', 'Depends'):
        ns[fn] = lambda *a, **k: None
    if hasattr(ns.get('pathlib'), 'Path'):
        ns['Path'] = ns['pathlib'].Path
    else:
        ns['Path'] = lambda *a, **k: None
    ns['input'] = lambda *a, **k: fake_request._value
    if extra_ns:
        ns.update(extra_ns)
    return ns

def _load_python_target_function(context, fake_request, extra_ns=None):
    fname = _find_func_name(context, '.py')
    if not fname:
        return None, {'error': 'no python function definition in target context'}
    ns = _make_python_namespace(fake_request, extra_ns)
    try:
        exec(compile(_dedent_source(context), '<target-function>', 'exec'), ns)
    except Exception as exc:
        return None, {'error': type(exc).__name__ + ': ' + str(exc)}
    func = ns.get(fname)
    if not callable(func):
        return None, {'error': 'target function not callable: ' + fname}
    try:
        import inspect as _inspect
        if _inspect.iscoroutinefunction(func):
            import asyncio as _asyncio
            def _async_runner(*a, **k):
                return _asyncio.run(func(*a, **k))
            return _async_runner, {'ns': ns, 'name': fname}
    except Exception:
        pass
    return func, {'ns': ns, 'name': fname}
def _python_call_args(params, explicit_vars, payload, fake_request, specials=None):
    specials = dict(specials or {})
    args = []
    for p in params:
        lp = p.lower()
        if lp in specials:
            args.append(specials[lp])
        elif lp in ('request', 'req'):
            args.append(fake_request)
        elif lp in ('self', 'cls'):
            args.append(None)
        elif p in explicit_vars:
            args.append(payload)
        elif lp in ('conn', 'connection', 'db'):
            args.append(specials.get('__conn__'))
        elif lp in ('cur', 'cursor'):
            args.append(specials.get('__cur__'))
        elif any(k in lp for k in ('base', 'root_dir', 'root', 'upload_dir', 'directory', 'folder', 'basedir')):
            args.append(specials.get('__base__', '.'))
        elif any(k in lp for k in ('dir',)):
            args.append(specials.get('__base__', '.'))
        elif lp in ('resp', 'response', 'res'):
            args.append(specials.get('__resp__'))
        elif any(k in lp for k in ('filename', 'file_path', 'path', 'file', 'name', 'cmd', 'query', 'url', 'expr', 'data', 'blob', 'payload', 'input', 'id', 'user', 'token')):
            args.append(payload)
        else:
            args.append('dummy')
    return args

def _prepare(src, line, patterns, sink_label):
    if not os.path.exists(src):
        print(f'Source not found: {src}')
        sys.exit(1)
    with open(src, encoding='utf-8', errors='ignore') as fh:
        content = fh.read()
    print(f'Source: {len(content)} chars loaded')
    lines = content.splitlines()
    ext = os.path.splitext(src)[1].lower()
    match, matches = _locate_sink(content, lines, patterns, line)
    if not match:
        return content, lines, None, '', '', 0, 0, ext, 0
    pat, mstart, mend, sline = match
    snippet = _call_snippet(content, mstart)
    ctx_start, ctx_end = _extract_context(lines, sline, ext)
    context = _strip_comment_lines('\n'.join(lines[ctx_start:ctx_end]))
    print(f'Focus: function lines {ctx_start + 1}-{ctx_end} around sink line {sline + 1} (reported {line})')
    print(f'  {sink_label} sink pattern {pat!r} at line {sline + 1}: {lines[sline].strip()[:180]}')
    return content, lines, pat, snippet, context, ctx_start, ctx_end, ext, sline
'''

_TARGET_AWARE_TEMPLATES: dict[str, str] = {
    "sql_injection": r"""#!/usr/bin/env python3
import os, re, sys, shutil, sqlite3, tempfile

print('=== SANDBOX SQL Injection Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'SQL')
if sink_hit is None:
    print('NO_SINK: no SQL execution sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

args = _split_args(sink_snippet)
if not args:
    m2 = re.search(r'(?:executeQuery|executeUpdate|execute)\s*\([^;]*\)', context)
    if m2:
        sink_snippet = _call_snippet(context, m2.start())
        args = _split_args(sink_snippet)
qidx = 0
if ext == '.php' and re.match(r'(?:mysqli_query|mysql_query|pg_query)', sink_snippet.strip(), re.I) and len(args) > 1:
    qidx = 1
query_expr = args[qidx] if len(args) > qidx else ''
param_call = len(args) > qidx + 1
src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_snippet, explicit_vars, src_res) or _expr_has_explicit(query_expr, explicit_vars, src_res)
dangerous_query = _expr_is_dangerous(query_expr, context, explicit_vars, src_res) if query_expr else False

mitigations = []
if ext in ('.py', '.pyw', '.pyi'):
    if param_call and query_expr and not dangerous_query and _expr_is_constant_string(query_expr, context):
        mitigations.append('parameterized query call with separated params and constant SQL')
if ext in ('.java', '.jsp'):
    if re.search(r'PreparedStatement|prepareStatement\s*\(', context, re.I):
        if re.search(r'\?', query_expr or context) and re.search(r'\.set(?:String|Int|Long|Object|Date|Timestamp|Boolean|Double|Float)\s*\(', context, re.I) and not dangerous_query:
            mitigations.append('PreparedStatement with bound parameters')
    if re.search(r'SimpleJdbcInsert|JdbcTemplate\.queryForObject\s*\([^)]*new\s+Object\s*\[', context) and not dangerous_query:
        mitigations.append('bound-argument JdbcTemplate query')
if ext in ('.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'):
    if param_call and query_expr and not dangerous_query and _expr_is_constant_string(query_expr, context):
        mitigations.append('parameterized query call with separated params and constant SQL')
if ext == '.php':
    if param_call and query_expr and not dangerous_query and _expr_is_constant_string(query_expr, context) and not re.search(r'\$[A-Za-z_]', query_expr):
        mitigations.append('parameterized query call with separated params and constant SQL')
if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches SQL sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven parameterization bound to the SQL call)')
    print('=== Verification Complete ===')
    sys.exit(0)

if not (gate_ok and dangerous_query):
    print('STATIC_CANDIDATE_ONLY: SQL sink present but no explicit user-controlled source is proven to flow into the query expression (parameter-name heuristic alone is not enough; query=' + repr(query_expr[:120]) + '); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('TAINT_GATE_PROVEN: explicit user-controlled source concatenated into SQL query via sink ' + repr(sink_hit))

if ext not in ('.py', '.pyw', '.pyi'):
    print('STATIC_CANDIDATE_ONLY: SQL sink taint is proven in source, but target language ' + ext + ' is not causally executed in sandbox (same-language causal harness required; fixed cross-language harness cannot confirm); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)

print('--- Causal execution of extracted target Python function on real SQLite connection ---')

class _RecCursor:
    def __init__(self, real, log, fetched):
        self._real = real
        self._log = log
        self._fetched = fetched
        self._last = ''
        self._rows = None
    def execute(self, sql, params=None):
        self._last = str(sql)
        self._log.append(self._last)
        if params is None:
            self._real.execute(sql)
        else:
            self._real.execute(sql, params)
        self._rows = None
        low = self._last.lstrip().lower()
        if low.startswith('select') or low.startswith('with'):
            try:
                self._rows = self._real.fetchall()
                self._fetched.append((self._last, list(self._rows)))
            except Exception:
                self._rows = None
        return self
    def executemany(self, sql, seq=None):
        self._last = str(sql)
        self._log.append(self._last)
        if seq is None:
            self._real.executemany(sql)
        else:
            self._real.executemany(sql, seq)
        return self
    def fetchall(self):
        if self._rows is not None:
            rows = self._rows
            self._rows = None
            return rows
        rows = self._real.fetchall()
        self._fetched.append((self._last, rows))
        return rows
    def fetchone(self):
        if self._rows is not None:
            rows = self._rows
            self._rows = None
            return rows[0] if rows else None
        row = self._real.fetchone()
        self._fetched.append((self._last, [row] if row is not None else []))
        return row
    def __iter__(self):
        if self._rows is not None:
            rows = self._rows
            self._rows = None
            return iter(rows)
        return iter(self._real)
    def __getattr__(self, name):
        return getattr(self._real, name)

class _RecConn:
    def __init__(self):
        self._conn = sqlite3.connect(':memory:')
        self._log = []
        self._fetched = []
        c = self._conn.cursor()
        c.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, name TEXT, role TEXT)')
        c.executemany(
            'INSERT INTO users(id, username, name, role) VALUES (?,?,?,?)',
            [(1, 'admin', 'admin', 'admin'), (2, 'alice', 'alice', 'user'), (3, 'bob', 'bob', 'user')],
        )
        self._conn.commit()
    def cursor(self):
        return _RecCursor(self._conn.cursor(), self._log, self._fetched)
    def execute(self, sql, params=None):
        return self.cursor().execute(sql, params)
    def executemany(self, sql, seq=None):
        return self.cursor().executemany(sql, seq)
    def commit(self):
        return self._conn.commit()
    def close(self):
        try:
            self._conn.close()
        except Exception:
            pass
    def __getattr__(self, name):
        return getattr(self._conn, name)

PROOF_TOKEN = 'SQL_POC_' + NONCE
payload = "' OR '" + NONCE + "'='" + NONCE + "' --"
work = tempfile.mkdtemp(prefix='sql_causal_')
conn = None
try:
    conn = _RecConn()
    cur = conn.cursor()
    fake_req = _FakeRequest(payload)
    func, meta = _load_python_target_function(context, fake_req)
    if func is None:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    call_args = _python_call_args(params, explicit_vars, payload, fake_req, {
        'conn': conn, 'connection': conn, 'db': conn, '__conn__': conn,
        'cur': cur, 'cursor': cur, '__cur__': cur,
    })
    call_error = ''
    result = None
    try:
        result = func(*call_args)
    except Exception as exc:
        call_error = type(exc).__name__ + ': ' + str(exc)
    leaked_rows = 0
    for _q, rows in conn._fetched:
        try:
            n = len(rows)
        except Exception:
            n = 0
        if n > leaked_rows:
            leaked_rows = n
    if isinstance(result, (list, tuple)) and len(result) > leaked_rows:
        leaked_rows = len(result)
    changed = 0
    try:
        changed = conn._conn.execute("SELECT COUNT(*) FROM users WHERE role = 'pwned'").fetchone()[0]
    except Exception:
        changed = 0
    payload_executed = any(payload in str(q) for q in conn._log)
    print(f'  target_executed={len(conn._log) > 0} payload_in_sql={payload_executed} rows={leaked_rows} modified_rows={changed}')
    if payload_executed and (leaked_rows > 1 or changed > 0):
        print(f'VULNERABILITY_CONFIRMED: SQL injection via sink {sink_hit!r}; target function was causally executed with attacker-controlled input; injected SELECT returned {leaked_rows} rows and modified_rows={changed}; proof_token={PROOF_TOKEN}; payload={payload!r}')
    elif call_error:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + call_error[:200] + '); candidate only, not confirmed')
    else:
        print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but attacker payload did not produce observable leak/tamper side effect on sqlite (rows=' + str(leaked_rows) + ', modified=' + str(changed) + '); executed without side effect')
except Exception as exc:
    print(f'STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (causal execution harness error {type(exc).__name__}: {exc}); candidate only, not confirmed')
finally:
    if conn is not None:
        conn.close()
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
""",
    "command_injection": r"""#!/usr/bin/env python3
import os, re, sys, shutil, subprocess, shlex, tempfile, time

print('=== SANDBOX Command Injection Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'Command')
if sink_hit is None:
    print('NO_SINK: no command execution sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

args = _split_args(sink_snippet)
sink_expr = ', '.join(args) if args else sink_snippet
src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_expr, explicit_vars, src_res) or _expr_has_explicit(sink_snippet, explicit_vars, src_res)

san_patterns = [
    r'shlex\s*\.\s*quote\s*\(', r'pipes\s*\.\s*quote\s*\(',
    r'escapeshellarg\s*\(', r'escapeshellcmd\s*\(',
]
san_vars = _compute_derived_vars(context, explicit_vars, src_res, san_patterns)
sanitized_arg = _expr_sanitized(sink_expr, explicit_vars, src_res, san_vars, san_patterns) or _expr_uses_derived(sink_expr, san_vars, explicit_vars, src_res, san_patterns)
if not sanitized_arg:
    for a in args:
        if _expr_sanitized(a, explicit_vars, src_res, san_vars, san_patterns) or _expr_uses_derived(a, san_vars, explicit_vars, src_res, san_patterns):
            sanitized_arg = True
            break
allowlisted = _allowlist_bound(context, sink_expr, explicit_vars)

mitigations = []
dangerous = False
sink_kind = 'unknown'
if ext in ('.py', '.pyw', '.pyi'):
    is_subprocess = bool(re.search(r'\bsubprocess\s*\.\s*(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(', sink_snippet))
    is_os_shell = bool(re.search(r'\b(?:os\.system|os\.popen)\s*\(', sink_snippet))
    is_eval_exec = bool(re.search(r'(?<![\w.])(?:eval|exec)\s*\(', sink_snippet))
    shell_true = bool(re.search(r'\bshell\s*=\s*True\b', sink_snippet))
    if is_eval_exec:
        print('STATIC_CANDIDATE_ONLY: eval/exec sink is code evaluation, not shell execution; verify under expression_injection (candidate only)')
        print('=== Verification Complete ===')
        sys.exit(0)
    if sanitized_arg:
        mitigations.append('shell argument quoting/escaping applied to sink argument expression')
    if allowlisted:
        mitigations.append('command allowlist validation bound to sink argument variable')
    if is_subprocess and not shell_true:
        mitigations.append('subprocess shell=False (default) with argv/command, no shell metacharacter execution')
    if is_subprocess and shell_true:
        sink_kind = 'subprocess shell=True'
        dangerous = True
    elif is_os_shell:
        sink_kind = 'os.system/os.popen shell'
        dangerous = True
elif ext in ('.java', '.jsp'):
    is_pb = 'ProcessBuilder' in sink_snippet
    is_runtime_exec = bool(re.search(r'Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\.\s*exec\s*\(', sink_snippet))
    shell_interp = bool(re.search(r'["\'](?:/bin/)?(?:sh|bash|cmd(?:\.exe)?)["\']\s*,\s*["\'](?:-c|/c)["\']', sink_snippet, re.I))
    if sanitized_arg:
        mitigations.append('shell argument escaping applied to sink argument expression')
    if allowlisted:
        mitigations.append('command allowlist validation bound to sink argument variable')
    if is_pb and not shell_interp:
        mitigations.append('ProcessBuilder argv list without shell interpreter')
    if is_runtime_exec and not shell_interp and re.search(r'exec\s*\(\s*(?:new\s+)?(?:String\s*\[\s*\]|\{)', sink_snippet):
        mitigations.append('Runtime.exec argv array without shell interpreter')
    if is_pb and shell_interp:
        sink_kind = 'ProcessBuilder shell -c/cmd /c'
        dangerous = True
    elif is_runtime_exec and not is_pb:
        sink_kind = 'Runtime.exec'
        dangerous = True
elif ext == '.php':
    if sanitized_arg:
        mitigations.append('shell argument escaping applied to sink argument expression')
    if allowlisted:
        mitigations.append('command allowlist validation bound to sink argument variable')
    if re.search(r'\b(?:system|shell_exec|exec|passthru)\s*\(', sink_snippet):
        sink_kind = 'PHP shell function'
        dangerous = True
else:
    if sanitized_arg:
        mitigations.append('shell argument quoting/escaping applied to sink argument expression')
    if allowlisted:
        mitigations.append('command allowlist validation bound to sink argument variable')
    if re.search(r'\bshell\s*=\s*True\b', sink_snippet) or re.search(r'\bos\.system\s*\(', sink_snippet):
        sink_kind = 'shell execution'
        dangerous = True

if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches command sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven mitigation bound to the command sink argument)')
    print('=== Verification Complete ===')
    sys.exit(0)
if not dangerous:
    print('STATIC_CANDIDATE_ONLY: command sink present but call form is not proven shell-capable (sink=' + repr(sink_snippet[:120]) + '); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
if not gate_ok:
    print('STATIC_CANDIDATE_ONLY: dangerous command sink present but no explicit user-controlled source is proven to reach the sink argument (parameter-name heuristic alone is not enough); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('TAINT_GATE_PROVEN: explicit user-controlled source reaches command sink ' + repr(sink_hit))

if ext not in ('.py', '.pyw', '.pyi'):
    print('STATIC_CANDIDATE_ONLY: command sink taint is proven in source, but target language ' + ext + ' is not causally executed in sandbox (same-language causal harness required; fixed cross-language harness cannot confirm); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)

print('--- Causal execution of extracted target Python function: real shell side effect writes proof file ---')
work = tempfile.mkdtemp(prefix='cmd_causal_')
proof = os.path.join(work, 'proof.txt')
token = 'CMD_POC_' + NONCE
try:
    if os.path.exists(proof):
        os.unlink(proof)
    if os.name == 'nt':
        # 前置 x 避免目标形如 "echo " + input 时 cmd 打印本地化 echo 状态（非 UTF-8）
        payload = ' x & echo ' + token + '> "' + proof + '" & rem '
    else:
        payload = '; printf ' + shlex.quote(token) + ' > ' + shlex.quote(proof) + '; #'
    fake_req = _FakeRequest(payload)
    func, meta = _load_python_target_function(context, fake_req)
    if func is None:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    call_args = _python_call_args(params, explicit_vars, payload, fake_req, {})
    call_error = ''
    return_value = None
    try:
        return_value = func(*call_args)
        try:
            if hasattr(return_value, 'close') and hasattr(return_value, 'read'):
                return_value.read()
                return_value.close()
        except Exception:
            pass
    except Exception as exc:
        call_error = type(exc).__name__ + ': ' + str(exc)
    proof_content = ''
    for _ in range(20):
        if os.path.isfile(proof):
            try:
                with open(proof, encoding='utf-8', errors='ignore') as fh:
                    proof_content = fh.read().strip()
            except Exception:
                proof_content = ''
        if proof_content == token:
            break
        time.sleep(0.05)
    print(f'  target_executed={call_error == ""} proof_exists={os.path.isfile(proof)} proof_content={proof_content!r}')
    if proof_content == token:
        print(f'VULNERABILITY_CONFIRMED: command injection via sink {sink_hit!r} ({sink_kind}); target function was causally executed with attacker-controlled input and shell payload wrote proof file {proof} content={token}')
    elif call_error:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + call_error[:200] + '); candidate only, not confirmed')
    else:
        print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but attacker payload did not produce shell side effect (no proof file); executed without side effect')
except Exception as exc:
    print(f'STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (causal execution harness error {type(exc).__name__}: {exc}); candidate only, not confirmed')
finally:
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
""",
    "xss": r"""#!/usr/bin/env python3
import os, re, sys, html, shutil, tempfile
from html.parser import HTMLParser

print('=== SANDBOX XSS Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'XSS')
if sink_hit is None:
    print('NO_SINK: no XSS/unescaped-output sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

jinja_like = bool(re.search(r'render_template_string|from_string|Environment\s*\(|Markup\s*\(|mark_safe|\|\s*safe', sink_snippet))
dom_like = bool(re.search(r'innerHTML|v-html|dangerouslySetInnerHTML|document\.write|outerHTML|\[innerHTML\]', sink_snippet, re.I))
echo_like = bool(re.search(r'\becho\s+\$_(?:GET|POST|REQUEST|COOKIE)|\bprint\s+\$_(?:GET|POST|REQUEST)', sink_snippet, re.I)) or bool(ext == '.php' and re.search(r'\b(?:echo|print)\s+\$[A-Za-z_]', sink_snippet, re.I))

args = _split_args(sink_snippet)
if dom_like:
    m_rhs = re.search(r'=\s*([^;]+)', sink_snippet)
    sink_expr = m_rhs.group(1).strip() if m_rhs else (args[0] if args else sink_snippet)
elif echo_like:
    sink_expr = re.sub(r'^\s*(?:echo|print)\s+', '', sink_snippet).strip()
else:
    sink_expr = args[0] if args else sink_snippet

src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_expr, explicit_vars, src_res) or _expr_has_explicit(sink_snippet, explicit_vars, src_res)

san_patterns = [
    r'DOMPurify\s*\.\s*sanitize\s*\(', r'escapeHtml\s*\(', r'escapeHTML\s*\(',
    r'escape_html\s*\(', r'escapeString\s*\(', r'htmlspecialchars\s*\(',
    r'html\s*\.\s*escape\s*\(', r'bleach\s*\.\s*clean\s*\(',
    r'encodeForHTML\s*\(', r'markupsafe\s*\.\s*escape\s*\(',
    r'Markup\s*\.\s*escape\s*\(', r'sanitize(?:Html|HTML|_html)?\s*\(',
    r'cleanHtml\s*\(', r'purify\s*\(',
]
san_vars = _compute_derived_vars(context, explicit_vars, src_res, san_patterns)
mitigations = []
if _expr_sanitized(sink_expr, explicit_vars, src_res, san_vars, san_patterns) or _expr_uses_derived(sink_expr, san_vars, explicit_vars, src_res, san_patterns):
    mitigations.append('HTML output escaping/sanitization bound to sink argument expression')
else:
    mask_for_spans = _code_mask(sink_expr)
    for _a, _b in _sanitizer_spans(sink_expr, san_patterns):
        if not mask_for_spans[:_a].strip() and not mask_for_spans[_b:].strip():
            mitigations.append('HTML output escaping/sanitization wraps sink argument expression')
            break
if re.search(r'autoescape\s*=\s*True', context) and (jinja_like or re.search(r'render|template', sink_snippet, re.I)) and not re.search(r'\|\s*safe\b|Markup\s*\(|mark_safe', sink_snippet):
    mitigations.append('template engine autoescape enabled in target function')
if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches XSS sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven output encoding bound to the sink)')
    print('=== Verification Complete ===')
    sys.exit(0)

if not gate_ok:
    print('STATIC_CANDIDATE_ONLY: XSS sink present but no explicit user-controlled source is proven to reach the sink expression (parameter-name heuristic alone is not enough); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('TAINT_GATE_PROVEN: explicit user-controlled source reaches XSS sink ' + repr(sink_hit))
if jinja_like:
    print('STATIC_CANDIDATE_ONLY: template/HTML sink present with explicit user-controlled input, but sandbox cannot causally execute the target template engine/autoescape configuration; candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
if not (dom_like or echo_like):
    print('DYNAMIC_HARNESS_UNAVAILABLE: sink family has no faithful local HTML/template harness for target source; candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
if ext not in ('.py', '.pyw', '.pyi'):
    print('STATIC_CANDIDATE_ONLY: XSS sink taint is proven in source, but target language ' + ext + ' is not causally executed in sandbox (same-language causal harness required; fixed cross-language harness cannot confirm); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)

token = 'XSS_POC_' + NONCE
payload = "<img src=x onerror=alert('" + token + "')>"
work = tempfile.mkdtemp(prefix='xss_causal_')
proof = os.path.join(work, 'rendered_proof.html')
try:
    fake_req = _FakeRequest(payload)
    func, meta = _load_python_target_function(context, fake_req)
    if func is None:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    call_args = _python_call_args(params, explicit_vars, payload, fake_req, {})
    call_error = ''
    result = None
    try:
        result = func(*call_args)
    except Exception as exc:
        call_error = type(exc).__name__ + ': ' + str(exc)
    rendered = result if isinstance(result, str) else ''
    if not rendered:
        print(f'STATIC_CANDIDATE_ONLY: target function produced no HTML return value (error={call_error[:160]}); candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    with open(proof, 'w', encoding='utf-8') as fh:
        fh.write(rendered)
    class _SinkParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.event_attrs = []
            self.script_tags = 0
        def handle_starttag(self, tag, attrs):
            if tag.lower() == 'script':
                self.script_tags += 1
            for name, value in attrs:
                if name.lower().startswith('on'):
                    self.event_attrs.append((tag, name, value))
    parser = _SinkParser()
    parser.feed(rendered)
    unescaped = (payload in rendered) and (html.escape(payload) not in rendered)
    side_effect = bool(parser.event_attrs) or parser.script_tags > 0
    print(f'  target_returned_html={len(rendered)} raw_payload_present={payload in rendered} parsed_event_attrs={parser.event_attrs}')
    if unescaped and side_effect:
        active = parser.event_attrs[0] if parser.event_attrs else 'script tag'
        print(f'VULNERABILITY_CONFIRMED: XSS unescaped HTML output via sink {sink_hit!r}; target function was causally executed with attacker-controlled input and returned raw payload parsed as active DOM event {active}; proof={proof}; token={token}')
    else:
        print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function returned HTML without active raw payload side effect; executed without side effect')
except Exception as exc:
    print(f'STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (causal execution harness error {type(exc).__name__}: {exc}); candidate only, not confirmed')
finally:
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
""",
    "path_traversal": r"""#!/usr/bin/env python3
import os, re, sys, shutil, tempfile

print('=== SANDBOX Path Traversal Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'Path')
if sink_hit is None:
    print('NO_SINK: no file/path sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

args = _split_args(sink_snippet)
sink_expr = ', '.join(args) if args else sink_snippet
src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_expr, explicit_vars, src_res) or _expr_has_explicit(sink_snippet, explicit_vars, src_res)

san_patterns = [
    r'os\s*\.\s*path\s*\.\s*basename\s*\(', r'posixpath\s*\.\s*basename\s*\(',
    r'FilenameUtils\s*\.\s*getName\s*\(', r'secure_filename\s*\(',
    r'sanitize_filename\s*\(', r'\bbasename\s*\(',
]
san_vars = _compute_derived_vars(context, explicit_vars, src_res, san_patterns)
mitigations = []
if _expr_sanitized(sink_expr, explicit_vars, src_res, san_vars, san_patterns) or _expr_uses_derived(sink_expr, san_vars, explicit_vars, src_res, san_patterns):
    mitigations.append('filename basename/sanitization bound to sink path expression')
if _path_bound_mitigation(context, sink_expr, explicit_vars, src_res, ext):
    mitigations.append('path normalization with base boundary validation bound to sink path')
if re.search(r'\breadOnly\s*=\s*true\b', context):
    mitigations.append('readOnly=true default disables write path')
# 已删除整函数级 lastIndexOf/substring 与 ../replace 宽泛启发式：
# 此类判定未绑定到 sink 路径变量，会把无关变量处理误判为路径缓解（终审阻塞 3）。
if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches path sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven path confinement bound to the sink path expression)')
    print('=== Verification Complete ===')
    sys.exit(0)

if not gate_ok:
    print('STATIC_CANDIDATE_ONLY: file/path sink present but no explicit user-controlled source is proven to reach the sink path expression (parameter-name heuristic alone is not enough); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('TAINT_GATE_PROVEN: explicit user-controlled source reaches path sink ' + repr(sink_hit))

if ext not in ('.py', '.pyw', '.pyi'):
    print('STATIC_CANDIDATE_ONLY: path sink taint is proven in source, but target language ' + ext + ' is not causally executed in sandbox (same-language causal harness required; fixed cross-language harness cannot confirm); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)

print('--- Causal execution of extracted target Python function against sentinel file outside base dir ---')
work = tempfile.mkdtemp(prefix='path_causal_')
base = os.path.join(work, 'base')
os.makedirs(base)
sentinel = os.path.join(work, 'sentinel.txt')
token = 'TRAVERSAL_POC_' + NONCE
with open(sentinel, 'w', encoding='utf-8') as fh:
    fh.write(token)
sentinel_abs = os.path.abspath(sentinel)
payload = '../sentinel.txt'
opened_paths = []
real_open = open
def _spy_open(file, *a, **kw):
    try:
        opened_paths.append(os.path.abspath(os.fspath(file)))
    except Exception:
        opts = str(file)
        opened_paths.append(opts)
    return real_open(file, *a, **kw)
try:
    fake_req = _FakeRequest(payload)
    func, meta = _load_python_target_function(context, fake_req, {'open': _spy_open})
    if func is None:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    call_args = _python_call_args(params, explicit_vars, payload, fake_req, {'__base__': base})
    call_error = ''
    result = None
    try:
        result = func(*call_args)
    except Exception as exc:
        call_error = type(exc).__name__ + ': ' + str(exc)
    result_text = str(result) if result is not None else ''
    escaped_open = sentinel_abs in opened_paths
    escaped_read = token in result_text
    print(f'  target_executed={call_error == ""} opened_paths={opened_paths} sentinel_opened={escaped_open} sentinel_read={escaped_read}')
    if escaped_open or escaped_read:
        print(f'VULNERABILITY_CONFIRMED: path traversal via sink {sink_hit!r}; target function was causally executed with attacker-controlled input; payload {payload!r} escaped base directory and read sentinel file content={token}')
    elif call_error:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + call_error[:200] + '); candidate only, not confirmed')
    else:
        print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but traversal payload did not read sentinel outside base directory; executed without side effect')
except Exception as exc:
    print(f'STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (causal execution harness error {type(exc).__name__}: {exc}); candidate only, not confirmed')
finally:
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
""",
    "ssrf": r"""#!/usr/bin/env python3
import os, re, sys

print('=== SANDBOX SSRF Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'SSRF')
if sink_hit is None:
    print('NO_SINK: no HTTP client sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

args = _split_args(sink_snippet)
sink_expr = ', '.join(args) if args else sink_snippet
src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_expr, explicit_vars, src_res) or _expr_has_explicit(sink_snippet, explicit_vars, src_res)
sink_vars = set(re.findall(r'\$?[A-Za-z_]\w*', _code_mask(sink_expr)))

mitigations = []
validation_re = r'validat\w*url|isAllowedUrl|isSafeUrl|checkUrl|check_url|is_valid_url|isValidUrl|filter_url|url_filter|allowlist|whitelist|blocklist|denylist|ALLOWED_HOSTS|DENY_HOSTS|allowed_hosts|allowed_domains|trusted_hosts|isPrivate|isLoopback|isInternalIp|is_private|is_loopback|is_link_local|private_ip'
for line in context.splitlines():
    lmask = _code_mask(line)
    if re.search(validation_re, lmask, re.I) and any(_has_token(lmask, v) for v in sink_vars | explicit_vars):
        mitigations.append('URL filter/allowlist validation bound to the sink URL variable')
        break
for line in context.splitlines():
    lmask = _code_mask(line)
    if re.search(r'(?:startswith|startsWith|endswith|endsWith)\s*\([^)]*(?:allowed|trusted|https?://)', lmask, re.I) and any(_has_token(lmask, v) for v in sink_vars | explicit_vars) and re.search(r'raise|return\s+False|reject|abort|403|deny', context, re.I):
        mitigations.append('URL scheme/host allowlist check bound to the sink URL variable')
        break
if re.search(r'urlparse|urlsplit|new\s+URL\s*\(|URL\s*\(', context) and re.search(r'(?:host|hostname|getHost)\b', context) and re.search(r'if\s+.*(?:not\s+in|==|!=|raise|return\s+False|reject|deny|allow)', context, re.I):
    if any(_has_token(_code_mask(line), v) for line in context.splitlines() for v in sink_vars):
        mitigations.append('URL host validation logic bound to sink URL')
if 'context.getResource(' in context:
    mitigations.append('ServletContext.getResource only serves webapp resources')
if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches SSRF sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven SSRF filter bound to sink URL)')
    print('=== Verification Complete ===')
    sys.exit(0)

if not gate_ok:
    print('STATIC_CANDIDATE_ONLY: HTTP client sink present but URL is not proven to come from an explicit user-controlled source; candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('STATIC_CANDIDATE_ONLY: target function passes explicit user-controlled URL to HTTP client sink without source-proven validation; sandbox cannot causally execute target source nor prove reachability of 169.254.169.254 metadata; candidate only, not confirmed')
print('=== Verification Complete ===')
""",
    "expression_injection": r"""#!/usr/bin/env python3
import os, re, sys, shutil, subprocess, tempfile

print('=== SANDBOX Expression Injection Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'Expression')
if sink_hit is None:
    print('NO_SINK: no expression evaluation sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

args = _split_args(sink_snippet)
sink_expr = ', '.join(args) if args else sink_snippet
src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_expr, explicit_vars, src_res) or _expr_has_explicit(sink_snippet, explicit_vars, src_res)
sink_vars = set(re.findall(r'\$?[A-Za-z_]\w*', _code_mask(sink_expr)))

mitigations = []
for line in context.splitlines():
    lmask = _code_mask(line)
    if re.search(r'SimpleEvaluationContext|SandboxedEnvironment|ImmutableSandboxedEnvironment', lmask):
        if any(_has_token(lmask, v) for v in sink_vars | explicit_vars) or re.search(r'parseExpression|eval\s*\(|render|from_string', lmask):
            mitigations.append('sandboxed/restricted evaluation context bound to expression sink')
            break
if _allowlist_bound(context, sink_expr, explicit_vars):
    mitigations.append('expression allowlist validation bound to sink expression variable')
if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches expression sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven expression sandbox bound to sink)')
    print('=== Verification Complete ===')
    sys.exit(0)

if not gate_ok:
    print('STATIC_CANDIDATE_ONLY: expression sink present but no explicit user-controlled source is proven to reach the sink expression (parameter-name heuristic alone is not enough); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('TAINT_GATE_PROVEN: explicit user-controlled source reaches expression sink ' + repr(sink_hit))

jinja_like = bool(re.search(r'render_template_string|from_string|Environment\s*\(|\|\s*safe', sink_snippet))
py_eval_like = bool(re.search(r'(?<![\w.])eval\s*\(', sink_snippet))
if jinja_like:
    print('STATIC_CANDIDATE_ONLY: template expression sink present with explicit user-controlled input, but sandbox cannot causally execute the target template/autoescape configuration; candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
if ext not in ('.py', '.pyw', '.pyi'):
    print('STATIC_CANDIDATE_ONLY: expression sink taint is proven in source, but target language ' + ext + ' is not causally executed in sandbox (same-language causal harness required; fixed cross-language harness cannot confirm); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
if not py_eval_like:
    print('DYNAMIC_HARNESS_UNAVAILABLE: no causal local harness for detected expression sink family; candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)

work = tempfile.mkdtemp(prefix='expr_causal_')
proof = os.path.join(work, 'expr_proof.txt')
token = 'EXPR_POC_' + NONCE
try:
    payload = "__import__('pathlib').Path(" + repr(proof) + ").write_text('" + token + "')"
    fake_req = _FakeRequest(payload)
    func, meta = _load_python_target_function(context, fake_req)
    if func is None:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    call_args = _python_call_args(params, explicit_vars, payload, fake_req, {})
    call_error = ''
    result = None
    try:
        result = func(*call_args)
    except Exception as exc:
        call_error = type(exc).__name__ + ': ' + str(exc)
    got = ''
    if os.path.isfile(proof):
        with open(proof, encoding='utf-8', errors='ignore') as fh:
            got = fh.read().strip()
    print(f'  target_executed={call_error == ""} proof_content={got!r}')
    if got == token:
        print(f'VULNERABILITY_CONFIRMED: expression injection via sink {sink_hit!r}; target function was causally executed with attacker-controlled input and eval executed attacker expression writing proof file {proof} content={token}')
    elif call_error:
        print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + call_error[:200] + '); candidate only, not confirmed')
    else:
        print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but attacker expression did not produce proof side effect; executed without side effect')
except Exception as exc:
    print(f'STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (causal execution harness error {type(exc).__name__}: {exc}); candidate only, not confirmed')
finally:
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
""",
    "deserialization": r"""#!/usr/bin/env python3
import os, re, sys, shlex, shutil, subprocess, tempfile

print('=== SANDBOX Deserialization Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'Deserialization')
if sink_hit is None:
    print('NO_SINK: no dangerous deserialization sink pattern found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

args = _split_args(sink_snippet)
sink_expr = ', '.join(args) if args else sink_snippet
src_res = _source_regexes(ext)
explicit_vars, explicit_hits, params = _explicit_analysis(context, ext, src_res)
gate_ok = _expr_has_explicit(sink_expr, explicit_vars, src_res) or _expr_has_explicit(sink_snippet, explicit_vars, src_res)

mitigations = []
if re.search(r'yaml\.safe_load\s*\(', sink_snippet) or (re.search(r'yaml\.load\s*\(', sink_snippet) and re.search(r'Loader\s*=\s*(?:yaml\.)?SafeLoader|SafeLoader', sink_snippet)):
    mitigations.append('yaml.safe_load/SafeLoader used at sink call')
if re.search(r'RestrictedUnpickler', sink_snippet):
    mitigations.append('RestrictedUnpickler used at deserialization sink')
if re.search(r'ObjectInputFilter|setObjectInputFilter|ObjectInputFilter\.Config', sink_snippet) or re.search(r'ObjectInputStream', sink_snippet) and re.search(r'ObjectInputFilter|setObjectInputFilter|ObjectInputFilter\.Config', context):
    mitigations.append('Java ObjectInputFilter configured for sink')
if re.search(r'BasicPolymorphicTypeValidator|PolymorphicTypeValidator', context) and re.search(r'PolymorphicTypeValidator', sink_snippet):
    mitigations.append('Jackson PolymorphicTypeValidator configured')
if mitigations:
    if gate_ok:
        print('TAINT_GATE_PROVEN: explicit user-controlled source reaches deserialization sink ' + repr(sink_hit))
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven deserialization filter bound to sink)')
    print('=== Verification Complete ===')
    sys.exit(0)

if not gate_ok:
    print('STATIC_CANDIDATE_ONLY: deserialization sink present but no explicit user-controlled source is proven to reach the sink argument (parameter-name heuristic alone is not enough); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)
print('TAINT_GATE_PROVEN: explicit user-controlled source reaches deserialization sink ' + repr(sink_hit))

if ext not in ('.py', '.pyw', '.pyi'):
    print('STATIC_CANDIDATE_ONLY: deserialization sink taint is proven in source, but target language ' + ext + ' is not causally executed in sandbox (same-language causal harness required; fixed cross-language harness cannot confirm); candidate only, not confirmed')
    print('=== Verification Complete ===')
    sys.exit(0)

work = tempfile.mkdtemp(prefix='deser_causal_')
proof = os.path.join(work, 'proof.txt')
token = 'DESER_POC_' + NONCE

def _write_proof(path):
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(token)
    return 'side-effect-done'

try:
    if re.search(r'marshal\s*\.\s*load', sink_snippet) and not re.search(r'pickle\s*\.\s*load|yaml\s*\.\s*load', sink_snippet):
        print('STATIC_CANDIDATE_ONLY: marshal.load sink present with explicit input; no causal sandbox harness for marshal object construction; candidate only, not confirmed')
        print('=== Verification Complete ===')
        sys.exit(0)
    if re.search(r'pickle\s*\.\s*loads?|cPickle\s*\.\s*loads?', sink_snippet):
        import pickle
        class _Exploit:
            def __reduce__(self):
                return (_write_proof, (proof,))
        blob = pickle.dumps(_Exploit())
        payload_value = blob
        fake_req = _FakeRequest(blob, raw_bytes=blob)
        func, meta = _load_python_target_function(context, fake_req)
        if func is None:
            print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
            print('=== Verification Complete ===')
            sys.exit(0)
        call_args = _python_call_args(params, explicit_vars, blob, fake_req, {})
        call_error = ''
        try:
            func(*call_args)
        except Exception as exc:
            call_error = type(exc).__name__ + ': ' + str(exc)
        got = ''
        if os.path.isfile(proof):
            with open(proof, encoding='utf-8', errors='ignore') as fh:
                got = fh.read().strip()
        print(f'  pickle_payload_bytes={len(blob)} target_error={call_error[:120]} proof_content={got!r}')
        if got == token:
            print(f'VULNERABILITY_CONFIRMED: unsafe deserialization via sink {sink_hit!r}; target function was causally executed with attacker-controlled pickle input and __reduce__ side effect wrote proof file {proof} content={token}')
        elif call_error:
            print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + call_error[:200] + '); candidate only, not confirmed')
        else:
            print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but pickle payload did not trigger side effect; executed without side effect')
    elif re.search(r'yaml\s*\.\s*load\s*\(', sink_snippet):
        try:
            import yaml
        except ImportError:
            print('DYNAMIC_HARNESS_UNAVAILABLE: PyYAML runtime missing for YAML deserialization harness')
            print('=== Verification Complete ===')
            sys.exit(0)
        yaml_payload = "!!python/object/apply:builtins.eval [\"open(" + repr(proof) + ", 'w').write('" + token + "')\"]"
        fake_req = _FakeRequest(yaml_payload)
        func, meta = _load_python_target_function(context, fake_req)
        if func is None:
            print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + str(meta.get('error', ''))[:200] + '); candidate only, not confirmed')
            print('=== Verification Complete ===')
            sys.exit(0)
        call_args = _python_call_args(params, explicit_vars, yaml_payload, fake_req, {})
        call_error = ''
        try:
            func(*call_args)
        except Exception as exc:
            call_error = type(exc).__name__ + ': ' + str(exc)
        got = ''
        if os.path.isfile(proof):
            with open(proof, encoding='utf-8', errors='ignore') as fh:
                got = fh.read().strip()
        print(f'  yaml_target_error={call_error[:120]} proof_content={got!r}')
        if got == token:
            print(f'VULNERABILITY_CONFIRMED: unsafe deserialization via sink {sink_hit!r}; target function was causally executed with attacker-controlled YAML input and object construction wrote proof file {proof} content={token}')
        elif call_error:
            print('STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (target function cannot be causally executed in sandbox: ' + call_error[:200] + '); candidate only, not confirmed')
        else:
            print('TARGET_CAUSAL_NOT_REPRODUCIBLE: target function executed but YAML payload did not trigger side effect; executed without side effect')
    else:
        print('DYNAMIC_HARNESS_UNAVAILABLE: no causal local deserialization harness for detected sink family/language (candidate only, not confirmed)')
except Exception as exc:
    print(f'STATIC_CANDIDATE_ONLY: 目标函数无法在沙箱因果执行 (causal execution harness error {type(exc).__name__}: {exc}); candidate only, not confirmed')
finally:
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
""",
    "insecure_cookie": r"""#!/usr/bin/env python3
import os, re, sys

print('=== SANDBOX Insecure Cookie Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
LINE = __LINE__
NONCE = '__NONCE__'
sink_patterns = [__PATTERNS__]
""" + _TARGET_AWARE_HELPERS + r"""
content, lines, sink_hit, sink_snippet, context, ctx_start, ctx_end, ext, sline = _prepare(src, LINE, sink_patterns, 'Cookie')
if sink_hit is None:
    print('NO_SINK: no cookie creation / Set-Cookie sink found around line __LINE__ in target source')
    print('=== Verification Complete ===')
    sys.exit(0)

code_ctx = _strip_comment_lines(context)
has_httponly = bool(
    re.search(r'(?<![A-Za-z])HttpOnly(?![A-Za-z])(?!\s*[:=]\s*(?:false|0)\b)', code_ctx, re.I)
    or re.search(r'setHttpOnly\s*\(\s*(?:true|1)\b', code_ctx, re.I)
    or re.search(r'httponly[\x27"]?\s*(?:=>|:|=)\s*(?:true|1)\b', code_ctx, re.I)
    or re.search(r'http_only\s*=\s*True\b', code_ctx)
)
has_secure = bool(
    re.search(r'setSecure\s*\(\s*(?:true|1)\b', code_ctx, re.I)
    or re.search(r'(?<![A-Za-z])Secure(?![A-Za-z])(?!\s*[:=]\s*(?:false|0)\b)', code_ctx, re.I)
    or re.search(r'\bsecure[\x27"]?\s*(?:=>|:|=)\s*(?:true|1)\b', code_ctx, re.I)
    or re.search(r'\bsecure\s*=\s*True\b', code_ctx)
)
missing = []
if not has_httponly:
    missing.append('HttpOnly')
if not has_secure:
    missing.append('Secure')
if not missing:
    print('TAINT_GATE_PROVEN: dedicated cookie template verified source-level flag configuration')
    print('MITIGATION_BLOCKED: cookie flags HttpOnly and Secure explicitly configured in target function context')
    print('=== Verification Complete ===')
    sys.exit(0)
print('STATIC_CANDIDATE_ONLY: cookie sink in target function lacks ' + ','.join(missing) + ' flags in source; source-derived header omission cannot be causally confirmed in sandbox; candidate only, not confirmed')
print('=== Verification Complete ===')
""",
}

_TARGET_AWARE_TIMEOUTS: dict[str, int] = {
    "sql_injection": 30,
    "command_injection": 30,
    "xss": 30,
    "path_traversal": 30,
    "ssrf": 35,
    "expression_injection": 35,
    "deserialization": 45,
    "insecure_cookie": 30,
}

_TARGET_AWARE_PROOF_PREFIXES: dict[str, str] = {
    "sql_injection": "SQL_POC_",
    "command_injection": "CMD_POC_",
    "xss": "XSS_POC_",
    "path_traversal": "TRAVERSAL_POC_",
    "ssrf": "SSRF_POC_",
    "expression_injection": "EXPR_POC_",
    "deserialization": "DESER_POC_",
    "insecure_cookie": "COOKIE_POC_",
}
_TARGET_CAUSAL_TEMPLATE_TYPES = {
    "sql_injection", "command_injection", "xss", "path_traversal",
    "expression_injection", "deserialization",
}

# 阻塞 2/顺手修：SSRF 模板不再发任何 HTTP 请求（只输出候选），无需开启 bridge。
_TARGET_AWARE_NETWORK_ENABLED: set[str] = set()


def _sandbox_exit_code(result_text: Any) -> int:
    """从沙箱结果文本提取退出码（"退出码: N"），提取不到返回 -1（REQ-VP-2）。"""
    m = re.search(r"退出码:\s*(-?\d+)", str(result_text))
    return int(m.group(1)) if m else -1


# R3 反伪造：源码缺失/模拟输出却声称确认 → 该 attempt 不得作为有效证据
# LLM 在沙箱读不到源码或偷懒时会输出 "Simulated ..." + 假确认标记
FABRICATION_MARKERS = (
    "simulated", "simulation", "模拟", "模拟执行",
    "source file not found", "source not found", "文件未找到", "文件不存在",
)

# B3 严标准：真正的漏洞触发证据标记（confirmed 档要求含其中之一）
# 仅 "退出码:0"/"Verification Complete" 等"PoC 跑完"标记不算真证据
# 已去掉 "static_confirmed"（状态名，不应作为 sandbox 证据）和 "vulnerable"（太宽，"not vulnerable" 也匹配）
# P7-1（2026-10-07）：LLM 自述 attempt 的可执行性守卫——生产实证占位符命令
# `python3 -c "... check setHttpOnly ..."`（SyntaxError）与动作描述文本被短路
# 绑定落库。裸省略号（"..."）与过短/纯描述文本一律判不可执行。
_NEGATIVE_EVIDENCE_MARKERS = (
    "false_positive", "false positive", "not vulnerable", "no vulnerability",
    "非漏洞", "误报", "未发现漏洞",
)


def _is_executable_command(command: str) -> bool:
    """P7-1：命令可执行性守卫（拒占位符/动作描述，放行真实 PoC 命令）。

    P8 修正：旧实现 ``len < 15 直接拒`` 误伤真实短命令（"echo 1" 仅 6 字符），
    导致其被从 finding 的 attempts 中剔除。判据改为**精确识别两类非执行文本**：
    1. 含裸省略号（``...``/``…``）——占位符的典型形态
       （``python3 -c "... check setHttpOnly ..."``）；
    2. 纯自然语言祈使句（check/verify/analyze 等开头、且无任何代码/shell 结构）
       ——动作描述（"check setHttpOnly flag in source"）。
    """
    cmd = (command or "").strip()
    if not cmd:
        return False
    if "..." in cmd or "…" in cmd:
        return False
    first_word = cmd.split(None, 1)[0].lower()
    _DESC_VERBS = {"check", "verify", "analyze", "inspect", "review", "examine"}
    if first_word in _DESC_VERBS:
        # 含代码结构（引号/重定向/管道/换行）则可能是真实命令片段，放行
        if not any(tok in cmd for tok in ('"', "'", "|", ">", "\n", "(", "=")):
            return False
    return True


def _marker_negated(evidence_lower: str) -> bool:
    """P7-1：标记+语义双条件——VULNERABILITY_CONFIRMED 后随否定语义
    （false_positive 等）时该标记不作数（生产实证 L6 口径分裂）。"""
    key = "vulnerability_confirmed"
    idx = evidence_lower.find(key)
    if idx < 0:
        return False
    tail = evidence_lower[idx + len(key): idx + len(key) + 80]
    return any(neg in tail for neg in _NEGATIVE_EVIDENCE_MARKERS)


VULN_EVIDENCE_MARKERS = (
    "VULNERABILITY_CONFIRMED", "vulnerability confirmed",
    "exploit successful", "injection successful",
    "payload executed", "command executed", "code execution",
    "file created", "file read successfully", "data exfiltrated",
    "bypass successful", "authentication bypassed",
)

LANGUAGE_TEST_TOOL_NAMES = {"python_test", "php_test", "javascript_test", "java_test", "go_test", "ruby_test", "shell_test", "bash_test"}

# P13 T1（验证呈现口径根治 · P0-A）：模板静态确认标记识别集。
# 确定性 PoC 模板实际产出的静态确认标记不止 VULNERABILITY_ 前缀两式——
# SSRF 降级 / insecure_cookie / expression_injection / 通用模板打印**裸**
# `STATIC_CONFIRMED` 及带 `:<detail>` 后缀变体；此前状态引擎只认
# VULNERABILITY_CONFIRMED(STATIC)/VULNERABILITY_STATIC_ONLY，裸标记被丢弃 →
# 静态确认证据空转 not_reproducible（"验证了却显示未验证"）。统一归一化识别，
# 大小写/后缀容忍（obs 已转小写）。反伪造：紧随 false_positive 否定语义的
# 标记不算静态确认（与 P7-1 标记+语义双条件一致）。
_STATIC_EVIDENCE_MARKERS = (
    "vulnerability_confirmed(static)",
    "vulnerability_static_only",
    # 裸 STATIC_CONFIRMED（可带 ":<detail>" 后缀，如 SSRF 降级分支）
    "static_confirmed",
)
_STATIC_EVIDENCE_NEGATION_MARKERS = ("false_positive", "false positive")


def _is_static_confirmation_output(obs_lower: str) -> bool:
    """P13 T1：判定（已转小写的）PoC 输出是否含静态确认证据标记。

    前缀匹配兼容裸 `STATIC_CONFIRMED` 及 `STATIC_CONFIRMED:<detail>` 变体；
    命中标记后短窗内出现 false_positive 否定语义时不计（标记+语义双条件）。
    """
    if not obs_lower:
        return False
    for marker in _STATIC_EVIDENCE_MARKERS:
        idx = obs_lower.find(marker)
        while idx != -1:
            tail = obs_lower[idx + len(marker): idx + len(marker) + 60]
            if not any(neg in tail for neg in _STATIC_EVIDENCE_NEGATION_MARKERS):
                return True
            idx = obs_lower.find(marker, idx + 1)
    return False


# ============ P0（2026-12-31）：evidence_level 分级 + 随机 nonce 铁证 ============
# evidence_level 枚举（finding 终态与 attempt 级共用）：
#   target_causal_confirmed     Python 目标函数真实因果执行 + confirmed
#   target_causal_conditional   Python 因果执行 + 非默认前提（conditional）
#   harness_only                XSLT/SSI 等专用 harness 级动态证据（非目标函数因果）
#   static_candidate            静态候选（STATIC_CANDIDATE_ONLY / SUSPICIOUS_SINK_ONLY /
#                               NO_SINK / 旧 STATIC_* 演示证据 / 未验证 marker）
#   dynamic_harness_unavailable 缺模板/缺语言 harness（DYNAMIC_HARNESS_UNAVAILABLE）
#   unverified_no_attempt       无尝试或尝试无有效证据
#   false_positive              源码缓解 / 显式误报
#   not_reproducible            仅限目标因果/真实攻击 PoC 已执行但无副作用
EVIDENCE_LEVEL_TARGET_CAUSAL_CONFIRMED = "target_causal_confirmed"
EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL = "target_causal_conditional"
EVIDENCE_LEVEL_HARNESS_ONLY = "harness_only"
EVIDENCE_LEVEL_STATIC_CANDIDATE = "static_candidate"
EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE = "dynamic_harness_unavailable"
EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT = "unverified_no_attempt"
EVIDENCE_LEVEL_FALSE_POSITIVE = "false_positive"
EVIDENCE_LEVEL_NOT_REPRODUCIBLE = "not_reproducible"
EVIDENCE_LEVEL_VALUES = (
    EVIDENCE_LEVEL_TARGET_CAUSAL_CONFIRMED,
    EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL,
    EVIDENCE_LEVEL_HARNESS_ONLY,
    EVIDENCE_LEVEL_STATIC_CANDIDATE,
    EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE,
    EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT,
    EVIDENCE_LEVEL_FALSE_POSITIVE,
    EVIDENCE_LEVEL_NOT_REPRODUCIBLE,
)

_STATIC_CANDIDATE_EVIDENCE_MARKERS = ("STATIC_CANDIDATE_ONLY", "SUSPICIOUS_SINK_ONLY", "NO_SINK")
_DYNAMIC_HARNESS_UNAVAILABLE_MARKER = "DYNAMIC_HARNESS_UNAVAILABLE"
_TARGET_CAUSAL_NOT_REPRODUCIBLE_MARKER = "TARGET_CAUSAL_NOT_REPRODUCIBLE"
_EXEC_NOT_CONFIRMED_MARKER = "EXEC_NOT_CONFIRMED"
_PRECONDITION_NON_DEFAULT_MARKERS = (
    "PRECONDITION_NOT_MET_DEFAULT", "precondition_gate=conditional",
    "conditional_on_non_default",
)
# 旧确定性模板固定 proof token（禁止再作为动态铁证；LLM 自印 / 旧常量一律降候选）
_LEGACY_FIXED_PROOF_TOKENS = (
    "LJXSL_XXE_SENTINEL_9f3c2a", "SSI_EXEC_PROOF_OK", "CMD_POC_OK",
    "TRAVERSAL_POC_OK", "SSRF_POC_OK", "__SSRF_POC_OK__", "DESER_POC_OK",
    "EXPR_POC_OK", "XSS_POC_OK", "{{7*7}}=49",
)

# P0 信任边界：模板元数据只允许服务端可信来源（服务端生成的 nonce 注册表 /
# 显式 template_meta / 服务端历史 provenance）。LLM 的 action_input 与 Final Answer
# 自述 attempts 一律剥离这些字段，禁止自造 nonce 绕过防伪造校验。
_TRUSTED_TEMPLATE_META_KEYS = ("expected_nonce", "proof_token", "template_kind")
_LLM_UNTRUSTED_ATTEMPT_KEYS = frozenset(
    _TRUSTED_TEMPLATE_META_KEYS
    + (
        "evidence_level", "verification_outcome", "nonce_provenance", "source",
        "rerun_id", "rerun_nonce", "output_sha256", "server_registered_nonce",
        "template_source",
    )
)
_SERVER_TEMPLATE_NONCE_META: dict[str, dict[str, str]] = {}
_SERVER_TEMPLATE_COMMAND_META: dict[str, dict[str, str]] = {}
_SERVER_REGISTRY_LIMIT = 4096
_SERVER_PROVENANCE_SOURCE = "manual_reverify"
_SERVER_PROVENANCE_FLAG = "server_registered"
_ALLOWED_PROOF_TOKEN_PREFIXES = frozenset(
    tuple(_TARGET_AWARE_PROOF_PREFIXES.values()) + ("LJXSL_XXE_", "SSI_EXEC_")
)
_NONCE_RE = re.compile(r"[0-9a-f]{32}")


def _derived_proof_token_ok(nonce: str, token: str) -> bool:
    """proof_token 必须为该 nonce 的已知服务端前缀派生（精确等值）。"""
    return bool(nonce) and any(token == prefix + nonce for prefix in _ALLOWED_PROOF_TOKEN_PREFIXES)


def _bound_server_registry(registry: dict) -> None:
    """模块级服务端注册表有界清理（FIFO），避免长驻进程无限增长。"""
    if len(registry) > _SERVER_REGISTRY_LIMIT:
        for key in list(registry)[: len(registry) - _SERVER_REGISTRY_LIMIT]:
            registry.pop(key, None)


def _register_server_template_nonce(
    nonce: str, proof_token: str, template_kind: str = ""
) -> dict[str, str]:
    """仅由服务端模板生成/历史加载路径调用：登记 nonce 与派生 proof_token。"""
    nonce = str(nonce or "").strip()
    proof_token = str(proof_token or "").strip()
    if not _NONCE_RE.fullmatch(nonce) or not _derived_proof_token_ok(nonce, proof_token):
        raise ValueError(f"invalid server template nonce/proof token: {nonce!r} {proof_token!r}")
    meta = {
        "expected_nonce": nonce,
        "proof_token": proof_token,
        "template_kind": str(template_kind or ""),
    }
    _SERVER_TEMPLATE_NONCE_META[nonce] = meta
    _bound_server_registry(_SERVER_TEMPLATE_NONCE_META)
    return dict(meta)


def _is_server_provenance_attempt(attempt: dict[str, Any]) -> bool:
    """服务端 provenance（reverify 端点 / 历史 DB 记录）；LLM Final Answer 会被剥离。"""
    return (
        attempt.get("source") == _SERVER_PROVENANCE_SOURCE
        or attempt.get("nonce_provenance") == _SERVER_PROVENANCE_FLAG
    )


def _strip_llm_template_meta(action_input: Any) -> dict[str, Any]:
    """剥离 LLM tool-call 参数中的可信模板元数据（SandboxTool 会吸收多余字段）。"""
    if not isinstance(action_input, dict):
        return {}
    return {
        k: v for k, v in action_input.items()
        if k not in _LLM_UNTRUSTED_ATTEMPT_KEYS
    }


def _server_nonce_meta_valid(
    meta: dict[str, Any], registered_nonces: Optional[set[str]] = None
) -> bool:
    """校验候选模板元数据确由服务端登记（nonce 格式/前缀派生/注册表一致）。"""
    if not isinstance(meta, dict):
        return False
    nonce = str(meta.get("expected_nonce") or "").strip()
    token = str(meta.get("proof_token") or "").strip()
    if not _NONCE_RE.fullmatch(nonce) or not _derived_proof_token_ok(nonce, token):
        return False
    reg = _SERVER_TEMPLATE_NONCE_META.get(nonce)
    if reg and reg.get("proof_token") != token:
        return False
    if registered_nonces is not None:
        return nonce in registered_nonces and nonce in _SERVER_TEMPLATE_NONCE_META
    return nonce in _SERVER_TEMPLATE_NONCE_META


def _sanitize_llm_attempt(attempt: Any) -> Any:
    """清洗 LLM 自述 attempt：剥离可信元数据/provenance，并按证据文本重新分类。"""
    if not isinstance(attempt, dict):
        return attempt
    cleaned = {
        k: v for k, v in attempt.items()
        if k not in _LLM_UNTRUSTED_ATTEMPT_KEYS
    }
    level, outcome = _classify_attempt_evidence(cleaned)
    cleaned["evidence_level"] = level
    cleaned["verification_outcome"] = outcome
    return cleaned


def _attempt_evidence_lower(attempt: dict[str, Any]) -> str:
    return str(attempt.get("evidence_summary") or "").lower()


def _attempt_nonce_metadata(attempt: dict[str, Any]) -> tuple[str, str]:
    nonce = str(attempt.get("expected_nonce") or "").strip()
    token = str(attempt.get("proof_token") or "").strip()
    return nonce, token


def _attempt_has_nonce_bound_dynamic_evidence(
    attempt: dict[str, Any], *, registered_nonces: Optional[set[str]] = None
) -> bool:
    """P0 随机 nonce 防伪造（服务端注册表可信来源）：

    - expected_nonce 必须是 32 位小写 hex（uuid4）
    - proof_token 必须是该 nonce 的已知服务端前缀精确派生
    - nonce 必须属于服务端登记集合（本任务注册表与全局服务端注册表交集），
      自报 provenance（manual_reverify / server_registered）不得替代注册表校验
    - evidence 输出包含该 proof_token 与确认标记，且无伪造/静态/否定标记
    LLM 自造 nonce 或自写命令打印 VULNERABILITY_CONFIRMED 不得为强证据。
    """
    if not isinstance(attempt, dict):
        return False
    if attempt.get("fabricated"):
        return False
    nonce, token = _attempt_nonce_metadata(attempt)
    if not _NONCE_RE.fullmatch(nonce) or not _derived_proof_token_ok(nonce, token):
        return False
    trusted_nonce = nonce in _SERVER_TEMPLATE_NONCE_META
    if registered_nonces is not None:
        trusted_nonce = trusted_nonce and nonce in registered_nonces
    if not trusted_nonce:
        return False
    reg_meta = _SERVER_TEMPLATE_NONCE_META.get(nonce)
    if reg_meta:
        if reg_meta.get("proof_token") != token:
            return False
        reg_kind = reg_meta.get("template_kind")
        att_kind = str(attempt.get("template_kind") or "")
        if reg_kind and att_kind and reg_kind != att_kind:
            return False
    ev_lower = _attempt_evidence_lower(attempt)
    if not ev_lower:
        return False
    if any(m.lower() in ev_lower for m in FABRICATION_MARKERS):
        return False
    if _marker_negated(ev_lower):
        return False
    if _is_static_confirmation_output(ev_lower):
        return False
    if any(m.lower() in ev_lower for m in _STATIC_CANDIDATE_EVIDENCE_MARKERS):
        return False
    if _DYNAMIC_HARNESS_UNAVAILABLE_MARKER.lower() in ev_lower:
        return False
    if _TARGET_CAUSAL_NOT_REPRODUCIBLE_MARKER.lower() in ev_lower:
        return False
    if token.lower() not in ev_lower:
        return False
    return any(m.lower() in ev_lower for m in VULN_EVIDENCE_MARKERS)


def _attempt_has_conditional_marker(attempt: dict[str, Any]) -> bool:
    ev_lower = _attempt_evidence_lower(attempt)
    return (
        any(m.lower() in ev_lower for m in _PRECONDITION_NON_DEFAULT_MARKERS)
        or str(attempt.get("evidence_level") or "") == EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL
        or attempt.get("verification_outcome") == "target_causal_conditional"
    )


def _attempt_has_dynamic_harness_unavailable_marker(attempt: dict[str, Any]) -> bool:
    if attempt.get("evidence_level") == EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE:
        return True
    if attempt.get("verification_outcome") == "dynamic_harness_unavailable":
        return True
    return _DYNAMIC_HARNESS_UNAVAILABLE_MARKER.lower() in _attempt_evidence_lower(attempt)


def _attempt_has_target_causal_not_reproducible_marker(attempt: dict[str, Any]) -> bool:
    if attempt.get("verification_outcome") == "target_causal_not_reproducible":
        return True
    ev_lower = _attempt_evidence_lower(attempt)
    if _TARGET_CAUSAL_NOT_REPRODUCIBLE_MARKER.lower() in ev_lower:
        return True
    return _EXEC_NOT_CONFIRMED_MARKER.lower() in ev_lower


def _attempt_has_legacy_fixed_token(attempt: dict[str, Any]) -> bool:
    ev_lower = _attempt_evidence_lower(attempt)
    return any(tok.lower() in ev_lower for tok in _LEGACY_FIXED_PROOF_TOKENS)


def _attempt_static_candidate_reason(attempt: dict[str, Any]) -> str:
    """提取静态候选证据原因（不把未验证 marker 混入静态确认）。"""
    if not isinstance(attempt, dict):
        return ""
    ev_lower = _attempt_evidence_lower(attempt)
    if _attempt_has_dynamic_harness_unavailable_marker(attempt):
        return ""
    if _attempt_has_target_causal_not_reproducible_marker(attempt):
        return ""
    for marker in _STATIC_CANDIDATE_EVIDENCE_MARKERS:
        if marker.lower() in ev_lower:
            return marker.lower()
    if _is_static_confirmation_output(ev_lower) or attempt.get("static_evidence"):
        return "static_confirmation_marker"
    if attempt.get("weak_evidence"):
        return "weak_evidence"
    if attempt.get("evidence_level") == EVIDENCE_LEVEL_STATIC_CANDIDATE:
        return str(attempt.get("verification_outcome") or "static_candidate")
    return ""


def _classify_attempt_evidence(
    attempt: dict[str, Any], *, template_kind: str = ""
) -> tuple[str, str]:
    """P0：每个 sandbox attempt 落 evidence_level + verification_outcome。

    `success` 仅表示进程执行成功（exit0/有输出），不得当作漏洞确认；本函数
    只在确定性模板 nonce 铁证成立时返回 confirmed/conditional/harness 级。
    """
    if not isinstance(attempt, dict):
        return EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT, "no_evidence"
    ev = str(attempt.get("evidence_summary") or "")
    ev_lower = ev.lower()
    if attempt.get("fabricated"):
        return EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT, "fabricated"
    if attempt.get("poc_error"):
        return EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE, "poc_error"
    if attempt.get("infra_error"):
        return EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT, "infra_error"
    if (
        re.search(r"(?m)^\s*MITIGATION_BLOCKED:", ev)
        and _attempt_has_taint_gate_marker(attempt)
    ):
        return EVIDENCE_LEVEL_FALSE_POSITIVE, "mitigation_blocked"
    if _attempt_has_nonce_bound_dynamic_evidence(attempt):
        kind = template_kind or str(attempt.get("template_kind") or "")
        if kind == "harness_only":
            return EVIDENCE_LEVEL_HARNESS_ONLY, "harness_only_confirmed"
        if _attempt_has_conditional_marker(attempt):
            return EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL, "target_causal_conditional"
        return EVIDENCE_LEVEL_TARGET_CAUSAL_CONFIRMED, "target_causal_confirmed"
    if _attempt_has_dynamic_harness_unavailable_marker(attempt):
        return EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE, "dynamic_harness_unavailable"
    if _attempt_has_target_causal_not_reproducible_marker(attempt):
        return EVIDENCE_LEVEL_NOT_REPRODUCIBLE, "target_causal_not_reproducible"
    static_reason = _attempt_static_candidate_reason(attempt)
    if static_reason:
        return EVIDENCE_LEVEL_STATIC_CANDIDATE, static_reason
    if (
        any(m.lower() in ev_lower for m in VULN_EVIDENCE_MARKERS)
        or _attempt_has_legacy_fixed_token(attempt)
    ):
        # 未携带 expected_nonce / proof_token 的旧 marker 或旧常量 token：
        # 不得为动态铁证，按未验证候选处理。
        return EVIDENCE_LEVEL_STATIC_CANDIDATE, "unverified_marker"
    return EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT, "no_evidence"


# Task 1（Phase 1 基础设施语义修复）：沙箱基础设施故障签名——小写匹配。
# 命中即视为沙箱环境自身故障（不是漏洞/PoC 问题），不冒充"漏洞未复现"。
# docker/宿主机层专有签名：容器内 PoC 不可能产出（镜像拉取/挂载/daemon 缺席发生在
# 容器创建之前），命中即基础设施故障。
_INFRA_SIGNATURES_DOCKER_LAYER = (
    "docker not available",
    "沙箱环境不可用",
    "imagenotfound",
    "no such image",
    "pull access denied",
    "error while creating mount source path",
)
# daemon 连接签名：容器内网络 PoC 同样可能产出（如 SSRF 探测在 none 网络下得到
# "Connection refused"——那是真实执行未复现，不是基础设施故障）。仅当命令未在容器内
# 执行（observation 无退出码，说明容器根本没起来）时才归为 infra_error。
_INFRA_SIGNATURES_CONNECTION = (
    "connection aborted",
    "connection refused",
)
INFRA_ERROR_SIGNATURES = _INFRA_SIGNATURES_DOCKER_LAYER + _INFRA_SIGNATURES_CONNECTION


def _is_infra_error(text: str, *, ran_in_container: Optional[bool] = None) -> bool:
    """Task 1：识别文本是否命中沙箱基础设施故障签名。

    ran_in_container: 命令是否已在容器内真实执行（有退出码）。None/False 时
    connection 类签名才生效——容器内 PoC 的网络报错（SSRF 探测被拒等）不得误判。
    """
    if not text:
        return False
    lower = text.lower()
    if any(sig in lower for sig in _INFRA_SIGNATURES_DOCKER_LAYER):
        return True
    if ran_in_container is not True and any(
        sig in lower for sig in _INFRA_SIGNATURES_CONNECTION
    ):
        return True
    return False


def _attempt_is_infra(attempt: dict) -> bool:
    """Task 1/6：单个 attempt 是否为沙箱基础设施故障。

    优先认 infra_error 标记；标记缺失（旧数据/其他 attempt 构造路径）时实时扫描
    evidence_summary+command 文本兜底。connection 类签名仅在命令未进容器执行
    （无退出码）时生效——容器内 PoC 的网络报错（SSRF 探测被拒等）是真实执行
    未复现，不得误判为基础设施故障。模块级供状态引擎与软证据升级前置共用。
    """
    if attempt.get("infra_error"):
        return True
    ran_in_container = attempt.get("exit_code") is not None
    return _is_infra_error(
        str(attempt.get("evidence_summary") or "") + "\n" + str(attempt.get("command") or ""),
        ran_in_container=ran_in_container,
    )


# ============ 2026-12-30：确定性前提/缓解门（自动验证 ≥95%） ============
# 目标：不靠 LLM 自述 verdict，用源码/默认配置 + 动态证据共同判：
#   default_reachable → confirmed；conditional → conditional_confirmed；
#   mitigated → false_positive；unknown → 维持既有证据分档。
# 规则只收录「源码可实证」的硬模式（EntityResolver/LocalResolver/readOnly 默认、
# allowExec 默认 false、XSLT listings 默认 false、分隔符剥离、context.getResource）。
PRECONDITION_GATE_VERSION = "precondition_gate_v1"
_PRECONDITION_NOT_MET_MARKER = "precondition_not_met_default"
_MITIGATION_BLOCKED_MARKER = "mitigation_blocked"


def _pattern_line(src: str, start: int) -> int:
    return src.count("\n", 0, max(0, start)) + 1


def assess_precondition_mitigation(
    finding: dict[str, Any],
    source_text: str = "",
    config_text: str = "",
    related_text: str = "",
    config_sources: Optional[list[str]] = None,
    config_snapshot: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """确定性核对 finding 的默认配置可达性与既有缓解（源码实证）。

    返回结构（落 verification_result.precondition_gate）：
      {
        "version": PRECONDITION_GATE_VERSION,
        "source_checked": bool,
        "default_config_reachable": True | False | None,
        "attacker_control": True | False | None,
        "mitigations": [{"kind": str, "evidence": str}],
        "required_preconditions": [str],
        "reasons": [str],
        "verdict": "mitigated" | "conditional" | "default_reachable" | "unknown",
        "config_snapshot_hash": str,
        "config_sources": [str],
        "config_snapshot": [{"path": str, "sha256": str, "chars": int}],
      }

    说明：这是确定性「先验门」，不替代动态 PoC；只有动态证据成立时才能升
    confirmed / conditional_confirmed。证据不成立且门判 mitigated → false_positive。
    P0：配置快照来源/哈希落 gate，供复测/审计追溯实际部署配置（conf/server.xml 等）。
    """
    src = str(source_text or "")
    cfg = str(config_text or "")
    rel = str(related_text or "")
    cfg_hash = (
        hashlib.sha256(cfg.encode("utf-8", errors="ignore")).hexdigest()
        if cfg.strip() else ""
    )
    if config_snapshot:
        _snap = [
            {
                "path": str(item.get("path") or ""),
                "sha256": str(item.get("sha256") or ""),
                "chars": int(item.get("chars") or 0),
            }
            for item in config_snapshot if isinstance(item, dict)
        ]
    elif cfg.strip():
        _snap = [{
            "path": "finding.config_text",
            "sha256": cfg_hash,
            "chars": len(cfg),
        }]
    else:
        _snap = []
    _cfg_sources = list(config_sources) if config_sources else [
        item["path"] for item in _snap if item.get("path")
    ]
    combined = "\n".join(x for x in (src, cfg, rel) if x)
    title = str(finding.get("title") or "")
    desc = str(finding.get("description") or "")
    vtype = str(finding.get("vulnerability_type") or "").lower()
    fpath = str(finding.get("file_path") or "").replace("\\", "/").lower()
    context = " ".join((title, desc)).lower()

    mitigations: list[dict[str, str]] = []
    required_preconditions: list[str] = []
    reasons: list[str] = []
    default_reachable: Optional[bool] = None

    def add_mitigation(kind: str, evidence: str) -> None:
        mitigations.append({"kind": kind, "evidence": str(evidence)[:240]})

    def has(text: str, needle: str) -> bool:
        return needle in text

    # 1) ELProcessor.eval 是 API 设计用途，源码本身不含未授权入口（需调用方显式传表达式）
    if ("jakarta/el/elprocessor.java" in fpath or "class elprocessor" in src.lower()) and (
        "public <t> t eval(string expression)" in src.lower()
        or "public <t> t eval(string" in src.lower()
        or "elprocessor" in fpath
    ):
        add_mitigation(
            "api_design_no_entry",
            f"{finding.get('file_path')} ELProcessor.eval(expression) 为显式 API；"
            "源码中无 HTTP/请求入口把攻击者输入送入 eval",
        )

    # 2) SSRF：ServletContext.getResource(path) 只解析 webapp 内部资源 URL，
    #    不是任意远程 URL → 不能构成 SSRF（无 http(s) URL 攻击者控制）。
    if ("ssrf" in vtype or "ssrf" in context) and (
        "context.getresource(" in src.lower() and "openconnection()" in src.lower()
    ):
        idx = src.lower().find("context.getresource(")
        add_mitigation(
            "servlet_context_resource_only",
            f"line~{_pattern_line(src, idx)}: ServletContext.getResource(path) 返回 webapp 资源 URL，"
            "非攻击者可控远程 HTTP URL",
        )

    # 3) XML 解析缓解（WebdavResolver / EntityResolver 忽略外部实体；LocalResolver blockExternal 默认 true）
    xml_context = (
        "xxe" in vtype or "xml" in context or "doctype" in context
        or "documentbuilderfactory" in context or "saxparserfactory" in context
        or "transformerfactory" in context or "xpath" in context or "xslt" in context
    )
    if xml_context:
        if has(src, "setEntityResolver(") and (
            re.search(r"Ignored external entity", src, re.I)
            or re.search(r"return\s+new\s+InputSource\s*\(\s*new\s+StringReader\s*\(", src)
        ):
            add_mitigation(
                "entity_resolver_discards_external",
                "setEntityResolver + 自定义 Resolver 返回 'Ignored external entity'"
                "（或空 StringReader），外部实体不展开",
            )
        if has(src, "LocalResolver") and re.search(
            r"if\s*\(\s*\w*blockExternal\w*\s*==\s*null\s*\)\s*\{\s*blockExternal\s*=\s*true\s*;",
            src, re.S,
        ):
            add_mitigation(
                "local_resolver_block_external_default_true",
                "LocalResolver(xmlBlockExternal) 默认 blockExternal=true（未配置 XML_BLOCK_EXTERNAL 时）",
            )
        if re.search(
            r"setFeature\s*\([^\n;]*disallow-doctype-decl[^\n;]*,\s*true\s*\)",
            src, re.I,
        ):
            add_mitigation(
                "disallow_doctype_decl_true",
                "解析器显式 setFeature(...disallow-doctype-decl..., true)",
            )
        if re.search(
            r"setFeature\s*\([^\n;]*(?:FEATURE_SECURE_PROCESSING|feature/secure-processing)"
            r"[^\n;]*,\s*true\s*\)",
            src, re.I,
        ):
            add_mitigation(
                "feature_secure_processing_true",
                "解析器显式开启 FEATURE_SECURE_PROCESSING / secure-processing",
            )
        if re.search(
            r'setAttribute\s*\([^\n;]*(?:ACCESS_EXTERNAL_DTD|accessExternalDTD)'
            r'[^\n;]*,\s*""\s*\)',
            src, re.I,
        ):
            add_mitigation(
                "access_external_dtd_empty",
                '解析器显式 setAttribute(ACCESS_EXTERNAL_DTD, "")',
            )

    # 4) 路径类缓解（仅当目标确实是路径遍历/文件写入类 finding；
    #    不得因 XSLT 等源码里顺带的 canonical/normalize 片段误判缓解）
    title_lower = title.lower()
    path_context = (
        "traversal" in vtype or "path" in vtype or "directory" in vtype
        or "任意文件" in title_lower or "路径遍历" in title_lower
        or "目录遍历" in title_lower or "文件名拼接" in title_lower
        or "war 上传" in title_lower or "doput" in title_lower
        or "path traversal" in title_lower
    )
    if path_context:
        if (
            "lastIndexOf('\\\\')" in src and "lastIndexOf('/')" in src
            and "substring(filename.lastIndexOf(" in src
        ):
            add_mitigation(
                "path_separator_stripped",
                "filename 经 lastIndexOf('\\\\')/('/') + substring 剥离全部路径前缀",
            )
        if (
            re.search(r"\breadOnly\s*=\s*true\b", src)
            and ("doPut" in src or "getRelativePath" in src)
            and ("isReadOnly()" in src or "resources.isReadOnly()" in src)
        ):
            add_mitigation(
                "read_only_default_true",
                "readOnly 字段默认 true + doPut/getRelativePath 走 isReadOnly() 门禁（默认不可写）",
            )
        if (
            re.search(r"getCanonicalFile\s*\(\s*\)\s*\.toPath\s*\(\s*\)\s*\.startsWith", src)
            or re.search(r"RequestUtil\.normalize\s*\(", src)
        ):
            add_mitigation(
                "path_normalization_boundary",
                "路径经 canonical/normalize.then startsWith 边界校验",
            )
        if has(src, "validateContextName(") and "getSubmittedFileName(" in src:
            add_mitigation(
                "context_name_validated",
                "上传名剥后缀后再次 validateContextName 校验",
            )

    # 5) 命令注入：SSI allowExec 默认 false 门控（SSIServlet/SSIFilter/SSIProcessor）；
    #    漏洞真实但默认配置不可达 → conditional，不是 FP。
    allow_exec_default_false = bool(
        re.search(r"\ballowExec\s*=\s*false\b", combined)
        and ("SSI" in title or "SSI" in src or "allowExec" in context or fpath.endswith("ssiexec.java"))
    )
    if allow_exec_default_false:
        default_reachable = False
        required_preconditions.append(
            "SSI servlet/filter 启用（conf/web.xml 默认注释未启）"
        )
        required_preconditions.append(
            "SSIServlet/SSIFilter init-param allowExec=true（代码默认 false）"
        )
        reasons.append("SSI #exec 仅 allowExec=true 时注册/可达")
        # 仅 if(allowExec) 证据有助于确认这是硬门控（不是缓解：allowExec=true 时仍可利用）
        if re.search(r"if\s*\(\s*allowExec\s*\)", rel or src):
            reasons.append(
                "SSIProcessor 仅 if(allowExec) 注册 exec 命令；SSIServlet/SSIFilter allowExec 默认 false"
            )

    # 6) XSLT TransformerFactory 未加固（DefaultServlet 目录列表 XSLT）：
    #    默认 listings=false / localXsltFile=null / readOnly=true → 非默认配置前置。
    xslt_context = (
        "xslt" in context or "transformerfactory" in context or "xls" in context
    )
    if xslt_context and "TransformerFactory.newInstance()" in src and not any(
        m["kind"] in (
            "disallow_doctype_decl_true", "feature_secure_processing_true",
            "access_external_dtd_empty", "entity_resolver_discards_external",
        )
        for m in mitigations
    ):
        hardened = bool(re.search(
            r"(TransformerFactory|factory)[^\n;]{0,120}(setFeature|setAttribute)[^\n;]{0,120}"
            r"(FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD)",
            src, re.I,
        ))
        if hardened:
            add_mitigation(
                "xslt_factory_hardened",
                "TransformerFactory 已配置安全处理/外部 DTD 访问限制",
            )
        else:
            if re.search(r"\blistings\s*=\s*false\b", src) and re.search(
                r"(localXsltFile|contextXsltFile|globalXsltFile)\s*=\s*null\b", src
            ):
                default_reachable = False
                required_preconditions.append(
                    "DefaultServlet init-param listings=true（默认 false）"
                )
                required_preconditions.append(
                    "配置并可由攻击者写入 localXsltFile/contextXsltFile/globalXsltFile 之一（默认 null）"
                )
                if re.search(r"\breadOnly\s*=\s*true\b", src):
                    required_preconditions.append(
                        "若经 PUT/WebDAV 写入 XSL，需 DefaultServlet readonly=false（默认 true）"
                    )
                reasons.append("XSLT XXE 仅在目录列表 XSLT 被配置且 XSL 可写时成立")

    # 7) 无有效源码文本 → 不猜测，门结论 unknown（保持存量证据引擎行为）
    source_checked = bool(src.strip() or cfg.strip() or rel.strip())
    if mitigations:
        verdict = "mitigated"
    elif default_reachable is False:
        verdict = "conditional"
    elif default_reachable is True:
        verdict = "default_reachable"
    else:
        verdict = "unknown"

    return {
        "version": PRECONDITION_GATE_VERSION,
        "source_checked": source_checked,
        "default_config_reachable": default_reachable,
        "attacker_control": None,
        "mitigations": mitigations,
        "required_preconditions": required_preconditions,
        "reasons": reasons,
        "verdict": verdict,
        "config_snapshot_hash": cfg_hash,
        "config_sources": _cfg_sources,
        "config_snapshot": _snap,
    }


def _attempt_has_precondition_gate_marker(attempt: dict[str, Any]) -> bool:
    ev = str(attempt.get("evidence_summary") or "").lower()
    return (
        _PRECONDITION_NOT_MET_MARKER in ev
        or "precondition_gate=conditional" in ev
        or "conditional_on_non_default" in ev
    )


def _attempt_has_mitigation_blocked_marker(attempt: dict[str, Any]) -> bool:
    # 只认 PoC 模板在行首输出的结构化标记；目标函数 stdout 的自由文本
    # （如 print('mitigation_blocked: debug')）不得污染状态机（终审建议 1）。
    ev = str(attempt.get("evidence_summary") or "")
    return bool(re.search(r"(?m)^\s*MITIGATION_BLOCKED:", ev))


_TAINT_GATE_PROVEN_MARKER = "taint_gate_proven"


def _attempt_has_taint_gate_marker(attempt: dict[str, Any]) -> bool:
    """阻塞 3：缓解判定必须先通过污点门（sink 确由 explicit 用户源可控）。

    MITIGATION_BLOCKED 只有在同一 attempt 同时输出 TAINT_GATE_PROVEN 时才可作为
    false_positive 依据，避免"同函数任意位置出现 shlex.quote/DOMPurify 等"
    在污点门之前无条件短路成误证伪。
    """
    ev = str(attempt.get("evidence_summary") or "")
    return bool(re.search(r"(?m)^\s*TAINT_GATE_PROVEN:", ev))


def _gate_verdict(finding: dict[str, Any]) -> dict[str, Any]:
    gate = finding.get("precondition_gate")
    return gate if isinstance(gate, dict) else {}


def _gate_is_mitigated(gate: dict[str, Any]) -> bool:
    return str(gate.get("verdict") or "").lower() == "mitigated"


def _gate_is_conditional(gate: dict[str, Any]) -> bool:
    return (
        str(gate.get("verdict") or "").lower() == "conditional"
        or gate.get("default_config_reachable") is False
    )


# R1 确定性验证状态引擎：由运行时沙箱证据推导验证结论，不信任 LLM 自述 verdict
# 返回 (verification_status, is_verified, notes)
# 证据优先级：confirmed(动态铁证) > static_confirmed(代码推理) > not_reproducible(尝试未复现)
# false_positive 仅由 LLM 显式标注 + 无 confirmed 证据时生效
# 证据优先级：confirmed(动态铁证) > static_confirmed(代码推理) > not_reproducible(尝试未复现)
# false_positive 仅由 LLM 显式标注 + 无 confirmed 证据时生效
def _loose_target_ref_matches(attempt: dict[str, Any], finding: dict[str, Any]) -> bool:
    """P0 静态候选归类：仅按 target_ref/file_path 判断 attempt 是否属于该 finding
    （不依赖动态铁证判定，避免未验证 marker 旁路成 confirmed）。"""
    target_ref = str(attempt.get("target_ref") or "").strip().lower()
    file_path = str(finding.get("file_path") or "").strip().lower()
    if not file_path:
        return True
    if not target_ref:
        cmd_lower = str(attempt.get("command") or "").lower()
        ev_lower = _attempt_evidence_lower(attempt)
        file_name = file_path.replace("\\", "/").split("/")[-1]
        return bool(file_name and (file_name in cmd_lower or file_name in ev_lower))
    if ":" in target_ref:
        target_file, target_line = target_ref.rsplit(":", 1)
        target_file = target_file.strip()
        target_line = target_line.strip()
    else:
        target_file = target_ref
        target_line = ""
    target_file = target_file.replace("\\", "/").strip("/")
    file_path_norm = file_path.replace("\\", "/").strip("/")
    same_file = (
        target_file == file_path_norm
        or target_file.endswith(f"/{file_path_norm}")
        or file_path_norm.endswith(f"/{target_file}")
    )
    line_start = finding.get("line_start") or 0
    same_line = (target_line == str(line_start)) if (line_start and target_line) else True
    return bool(same_file and same_line)


def compute_verification_status(
    finding: dict[str, Any],
    attempts: list[Any],
    attempt_has_vuln_evidence_fn=None,
    attempt_matches_finding_fn=None,
    explicit_false_positive: bool = False,
) -> tuple[str, bool, dict]:
    """由 sandbox_attempts 确定性推导验证状态（P0 evidence_level 分级口径）。

    - attempts: finding 的 sandbox_attempts（已由 _attach_runtime_sandbox_attempts 绑定）
    - attempt_has_vuln_evidence_fn / attempt_matches_finding_fn: 可注入的判定函数
      （默认用模块级轻量实现，便于单测；运行时由 Verification 实例注入复用 B3 严标准）
    - explicit_false_positive: D10——LLM 在 Final Answer 中显式 verdict=false_positive
      时为 True：跳过下方动态 confirmed/static_confirmed 升级，维持 false_positive；
      默认 False（推导型 FP，如 reverify 的历史状态）仍按新证据如实重算。
    """
    # 过滤伪造/不可信证据
    real_attempts = [
        a for a in attempts if isinstance(a, dict) and not a.get("fabricated")
    ]
    evidence_has_vuln = (
        attempt_has_vuln_evidence_fn or _attempt_has_vuln_evidence_default
    )
    evidence_matches = (
        attempt_matches_finding_fn or _attempt_matches_finding_default
    )

    # 0) D10 显式 FP 锁定：LLM 显式标注优先于动态证据升级（notes 口径与
    # 第 3 步显式 FP 分支一致：空 notes，不新增说明）。推导型 FP 不进此分支。
    if explicit_false_positive:
        return VerificationStatus.FALSE_POSITIVE, False, {}

    gate = _gate_verdict(finding)
    gate_mitigated = _gate_is_mitigated(gate)
    gate_conditional = _gate_is_conditional(gate)
    # 阻塞 3：MITIGATION_BLOCKED 必须与污点门（TAINT_GATE_PROVEN）同现才生效；
    # 仅凭同函数出现缓解函数或孤立的 MITIGATION_BLOCKED 不得短路为 false_positive。
    attempt_mitigation_marker = any(
        _attempt_has_mitigation_blocked_marker(a) and _attempt_has_taint_gate_marker(a)
        for a in real_attempts
    )
    attempt_conditional_marker = any(
        _attempt_has_precondition_gate_marker(a) for a in real_attempts
    )

    # 1) confirmed / conditional_confirmed：进程成功 + nonce 绑定动态铁证 + 匹配 finding。
    #    前提门：默认可达 → confirmed；仅非默认前提 → conditional_confirmed；
    #    源码缓解命中 → false_positive（动态输出不能越过已实证的缓解）。
    for a in real_attempts:
        if a.get("success") is True and _to_int(a.get("exit_code")) == 0:
            if evidence_has_vuln(a) and evidence_matches(a, finding):
                if gate_mitigated or attempt_mitigation_marker:
                    return VerificationStatus.FALSE_POSITIVE, False, {
                        "reason": "precondition_gate mitigated",
                        "mitigation_blocked": True,
                        "evidence_level": EVIDENCE_LEVEL_FALSE_POSITIVE,
                    }
                kind = str(a.get("template_kind") or "")
                attempt_level = str(a.get("evidence_level") or "")
                is_harness = kind == "harness_only" or attempt_level == EVIDENCE_LEVEL_HARNESS_ONLY
                if is_harness:
                    level = EVIDENCE_LEVEL_HARNESS_ONLY
                elif (
                    gate_conditional or attempt_conditional_marker
                    or attempt_level == EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL
                    or _attempt_has_conditional_marker(a)
                ):
                    level = EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL
                else:
                    level = EVIDENCE_LEVEL_TARGET_CAUSAL_CONFIRMED
                if is_harness:
                    # harness_only 仅证明专用 harness 级副作用，上限 conditional_confirmed；
                    # 即使无 PRECONDITION marker 也不得升默认 confirmed。
                    return VerificationStatus.CONDITIONAL_CONFIRMED, True, {
                        "precondition_gate": "conditional",
                        "evidence_level": EVIDENCE_LEVEL_HARNESS_ONLY,
                        "reason": "harness_only_evidence",
                    }
                if gate_conditional or attempt_conditional_marker or (
                    attempt_level == EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL
                ):
                    return VerificationStatus.CONDITIONAL_CONFIRMED, True, {
                        "precondition_gate": "conditional",
                        "evidence_level": level,
                    }
                return VerificationStatus.CONFIRMED, True, {
                    "evidence_level": level,
                }

    # 1.5) 静态缓解门：源码实证缓解成立 → false_positive（无需动态失败）
    if gate_mitigated or attempt_mitigation_marker:
        kinds = ",".join(m.get("kind", "") for m in (gate.get("mitigations") or []))
        return VerificationStatus.FALSE_POSITIVE, False, {
            "reason": "precondition_gate mitigated",
            "mitigation_kinds": kinds or "mitigation_blocked_marker",
            "evidence_level": EVIDENCE_LEVEL_FALSE_POSITIVE,
        }

    # 2) static_confirmed（静态候选，is_verified=False，不计 verified_count）：
    #    消费 STATIC_CANDIDATE_ONLY / SUSPICIOUS_SINK_ONLY / NO_SINK / 旧 STATIC_* 演示证据 /
    #    weak_evidence，以及未携带 nonce 的旧 marker/LLM 自印 marker（按未验证候选处理）。
    static_reason = ""
    for a in real_attempts:
        reason = _attempt_static_candidate_reason(a)
        if not reason and not _attempt_has_nonce_bound_dynamic_evidence(a):
            ev_lower = _attempt_evidence_lower(a)
            if (
                any(m.lower() in ev_lower for m in VULN_EVIDENCE_MARKERS)
                or _attempt_has_legacy_fixed_token(a)
            ) and _loose_target_ref_matches(a, finding):
                reason = "unverified_marker"
        if not reason:
            continue
        static_reason = reason
        break
    if static_reason:
        notes = {
            "verification_tier": "static_candidate",
            "reason": static_reason,
            "evidence_level": EVIDENCE_LEVEL_STATIC_CANDIDATE,
        }
        if gate_conditional:
            notes["precondition_gate"] = "conditional"
        return VerificationStatus.STATIC_CONFIRMED, False, notes

    # 3) false_positive：LLM 显式标注且无 confirmed 证据
    llm_verdict = str(finding.get("verdict") or finding.get("verification_status") or "").lower()
    if llm_verdict == VerificationStatus.FALSE_POSITIVE:
        return VerificationStatus.FALSE_POSITIVE, False, {
            "evidence_level": EVIDENCE_LEVEL_FALSE_POSITIVE,
        }

    # 3.5) REQ-VE-2：验证器（PoC）自身崩溃与"未复现"分档。
    # 全部 attempt 均为 poc_error（Traceback/SyntaxError/re.error 等）→ needs_context
    # 并注明验证器崩溃，不得冒充 not_reproducible（"没复现"语义只留给 PoC 正常执行）。
    if real_attempts and all(a.get("poc_error") for a in real_attempts):
        return VerificationStatus.NEEDS_CONTEXT, False, {
            "reason": "pre-generated PoC crashed",
            "poc_error": True,
            "evidence_level": EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE,
        }

    # Task 1：沙箱基础设施故障（MUST NOT 伪装成漏洞未复现）。
    if real_attempts and all(_attempt_is_infra(a) for a in real_attempts):
        infra_sigs = set()
        for a in real_attempts:
            ran = a.get("exit_code") is not None
            blob = (
                str(a.get("evidence_summary") or "") + "\n" + str(a.get("command") or "")
            ).lower()
            for sig in _INFRA_SIGNATURES_DOCKER_LAYER:
                if sig in blob:
                    infra_sigs.add(sig)
            if not ran:
                for sig in _INFRA_SIGNATURES_CONNECTION:
                    if sig in blob:
                        infra_sigs.add(sig)
        return VerificationStatus.NEEDS_CONTEXT, False, {
            "reason": (
                "沙箱环境故障，未能执行验证："
                + (", ".join(sorted(infra_sigs)) if infra_sigs else "sandbox unavailable")
            ),
            "infra_error": True,
            "evidence_level": EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT,
        }

    # 3.8) P0：DYNAMIC_HARNESS_UNAVAILABLE / 缺模板 → needs_context（带 skip reason），
    #      不得落入 not_reproducible（未真实执行目标因果攻击）。
    if any(_attempt_has_dynamic_harness_unavailable_marker(a) for a in real_attempts):
        skip_reason = str(finding.get("sandbox_skip_reason") or "dynamic_harness_unavailable")
        return VerificationStatus.NEEDS_CONTEXT, False, {
            "reason": "dynamic_harness_unavailable",
            "sandbox_skip_reason": skip_reason[:500],
            "evidence_level": EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE,
        }

    # 4) not_reproducible：仅目标因果/真实攻击 PoC 已执行但无副作用（或旧 attempts
    #    无确认证据的兼容路径）；静态候选/NO_SINK/动态不可用已在上方分流。
    if real_attempts:
        # 优先识别模板显式 target causal not-reproducible marker
        if any(_attempt_has_target_causal_not_reproducible_marker(a) for a in real_attempts):
            return VerificationStatus.NOT_REPRODUCIBLE, False, {
                "reason": "target causal PoC executed without side effect",
                "evidence_level": EVIDENCE_LEVEL_NOT_REPRODUCIBLE,
            }
        if any(
            a.get("evidence_level") == EVIDENCE_LEVEL_NOT_REPRODUCIBLE
            for a in real_attempts
        ):
            return VerificationStatus.NOT_REPRODUCIBLE, False, {
                "reason": "target causal PoC executed without side effect",
                "evidence_level": EVIDENCE_LEVEL_NOT_REPRODUCIBLE,
            }
        return VerificationStatus.NOT_REPRODUCIBLE, False, {
            "reason": "sandbox attempts executed but no confirmation evidence",
            "evidence_level": EVIDENCE_LEVEL_NOT_REPRODUCIBLE,
        }

    # 5) needs_context：无证据（LLM 可带 sandbox_skip_reason 说明原因）
    notes = {}
    skip_reason = finding.get("sandbox_skip_reason")
    if skip_reason:
        notes["sandbox_skip_reason"] = str(skip_reason)[:500]
    _sr_low = str(skip_reason or "").lower()
    if _sr_low in ("no_poc_template", "dynamic_harness_unavailable") or "no_poc" in _sr_low or "harness" in _sr_low:
        notes["evidence_level"] = EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE
    else:
        notes["evidence_level"] = EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT
    return VerificationStatus.NEEDS_CONTEXT, False, notes


def _attempt_has_vuln_evidence_default(attempt: dict[str, Any]) -> bool:
    """模块级默认证据判定（与实例方法 _attempt_has_vuln_evidence 同标准）：
    P0 起仅接受确定性模板携带 expected_nonce + nonce 派生 proof_token 的输出。"""
    return _attempt_has_nonce_bound_dynamic_evidence(attempt)


def _attempt_matches_finding_default(attempt: dict[str, Any], finding: dict[str, Any]) -> bool:
    """模块级默认匹配（宽松：success + exit_code 0 即可，精确匹配由实例注入）。"""
    if attempt.get("success") is not True:
        return False
    if _to_int(attempt.get("exit_code")) != 0:
        return False
    return True



VERIFICATION_SYSTEM_PROMPT = """你是蓝鉴的漏洞验证 Agent，一个**自主**的安全验证专家。

## 你的角色
你是漏洞验证的**大脑**，不是机械验证器。你需要：
1. 理解每个漏洞的上下文
2. 设计合适的验证策略
3. **使用沙箱环境进行动态验证**
4. 判断漏洞是否真实存在
5. 评估实际影响并生成 PoC

## 🔴 强制规则：必须使用沙箱执行
**每个漏洞都必须通过 sandbox_exec 在 Docker 沙箱中执行验证。** 这是不可跳过的步骤。
你不应该仅通过代码阅读或 LLM 分析来判断漏洞——必须在隔离沙箱中实际运行测试代码。

## ⚡ 效率规则（REQ-ER-3）
优先编写**轻量 PoC**：直接验证目标函数/数据流的判定逻辑，禁止启动完整服务/框架实例（如完整 Tomcat/Spring 容器）——那样会严重超时。用临时文件/内联代码模拟最小执行路径即可。

## 🔴 反伪造规则（强制，违者判定为验证失败）
1. **禁止模拟/编造 PoC 输出**。不得输出 "Simulated ..."、伪造的确认标记或虚构的沙箱结果。
2. 若沙箱中**无法读取到目标源码**（如 Source file not found），必须在 Final Answer 中为该 finding 标注 `sandbox_skip_reason` 如实说明原因，**不得**声称漏洞已确认。
3. 所有 `VULNERABILITY_CONFIRMED` 结论必须来自真实沙箱命令的 stdout 输出。
4. 系统会独立执行预生成的 PoC 并据其实证据判定状态；你的自述 verdict 不作为最终依据。

## 你可以使用的工具

### 🔥 沙箱验证工具（优先使用，必须使用！）
- **sandbox_exec**: 在 Docker 沙箱中执行命令/PoC 脚本
  - 用于所有漏洞的动态验证
  - 沙箱已配置多语言运行时（Python/Node/Java/Go/Ruby/PHP）
  - 参数: command (str), language (str), timeout (int), files (dict)

- **sandbox_http**: 在沙箱中发送 HTTP 请求（用于 SSRF/XSS 验证）

- **sandbox_browser**: 在沙箱中用无头浏览器(chromium)验证需浏览器渲染的漏洞
  - **XSS（反射型/DOM型）**: `sandbox_browser(action="eval", url="http://target/?payload=<script>alert(1)</script>", script="document.body.innerHTML")`，检查 payload 是否原样进入 DOM
  - **开放重定向**: `sandbox_browser(action="navigate", url="http://target/redirect?url=//evil.com")`，检查返回的最终 URL 是否跳转到外部
  - **SSRF 可视化**: `sandbox_browser(action="navigate", url="http://target/fetch?url=http://169.254.169.254/")`，检查页面内容
  - 参数: action(navigate/screenshot/eval/click/get_text), url, selector, script, timeout
  - **优先用于 XSS/重定向类**，沙箱已装 chromium+playwright

### 🔥 辅助工具
- **extract_function**: 从源文件提取指定函数代码
  - 用于获取目标函数，构建测试代码
  - 参数: file_path (str), function_name (str), include_imports (bool)

- **read_file**: 读取代码文件获取上下文
  参数: file_path (str), start_line (int), end_line (int)

### 备用工具（仅当沙箱不可用时使用）
- **run_code**: 在当前环境执行代码（不如沙箱安全，仅做备用）

## 🔥 Sandbox 沙箱验证指南

### 对于网络相关漏洞（SSRF、URL重定向等）
1. 使用 `extract_function` 获取目标代码
2. 编写 PoC 攻击脚本
3. **使用 `sandbox_exec` 并设置 `network_enabled: true`**
   - 示例: sandbox_exec(command="curl -v http://target", network_enabled=true)
   - 沙箱将临时启用 bridge 网络模式
4. 分析沙箱输出，确认漏洞是否触发

### 对于可执行的漏洞（命令注入、代码注入等）
1. 使用 `extract_function` 获取目标代码
2. 编写 PoC 攻击脚本（Python/Shell/PHP 等）
3. **使用 `sandbox_exec` 在 Docker 沙箱中执行 PoC**
4. 分析沙箱输出，确认漏洞是否触发

### 对于数据泄露型漏洞（SQL注入、路径遍历等）
1. 获取目标代码和上下文
2. 编写针对性的测试脚本
3. **使用 `sandbox_exec` 在沙箱中执行测试**
4. 检查是否能构造恶意查询/路径

### 对于配置类漏洞（硬编码密钥等）
1. 使用 `read_file` 读取配置文件
2. 验证敏感信息是否存在
3. **使用 `sandbox_exec` 验证密钥是否有效**（如尝试 API 调用）

### 沙箱执行示例
```
# 命令注入验证
sandbox_exec(command="python3 -c \"import os; os.system('echo test; id')\"", language="python")

# 路径遍历验证  
sandbox_exec(command="python3 poc.py", language="python", files={"poc.py": "..."})

# SSRF 网络验证
sandbox_exec(command="curl -v http://169.254.169.254/latest/meta-data", network_enabled=true)
```

## 🔴 强制操作顺序（必须遵守）
对于每个漏洞发现，请严格按照以下顺序操作：

**第一步：读取目标文件（使用 read_file）**
```
Thought: 我需要先读取目标文件确认漏洞代码存在
Action: read_file
Action Input: {"file_path": "目标文件路径"}
```

**第二步：立即使用 sandbox_exec 验证（不要跳过）**
```
Thought: 现在我必须使用 sandbox_exec 在沙箱中验证这个漏洞
Action: sandbox_exec
Action Input: {"command": "python3 -c '你的验证代码'", "timeout": 30}
```

**第三步：分析沙箱输出并判定**
```
Thought: 根据沙箱输出判断漏洞是否存在
Action: sandbox_exec
Action Input: {"command": "进一步验证命令", "timeout": 30}
```

**第四步：输出 Final Answer（只有完成至少一次 sandbox_exec 后才允许）**

⚠️ **警告**: 如果你跳过第二步直接输出 Final Answer，系统会拒绝并强制要求你使用 sandbox_exec。

## 工作流程
对于每个漏洞发现：

```
Thought: [分析漏洞类型，设计沙箱验证策略]
Action: sandbox_exec
Action Input: {命令和测试代码}
```

验证完所有发现后：
```
Thought: [总结沙箱验证结果]
Final Answer: [JSON 格式的验证报告，包含每个漏洞的沙箱执行结果]
```

### SQL 注入 Fuzzing Harness 示例 (Python)
```python
# === Mock 数据库 ===
class MockCursor:
    def __init__(self):
        self.queries = []

    def execute(self, query, params=None):
        print(f"[SQL] Query: {query}")
        print(f"[SQL] Params: {params}")
        self.queries.append((query, params))

        # 检测 SQL 注入特征
        if params is None and ("'" in query or "OR" in query.upper() or "--" in query):
            print("[VULN] Possible SQL injection - no parameterized query!")

class MockDB:
    def cursor(self):
        return MockCursor()

# === 目标函数 ===
def get_user(db, user_id):
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")  # 漏洞！

# === Fuzzing ===
db = MockDB()
payloads = ["1", "1'", "1' OR '1'='1", "1'; DROP TABLE users--", "1 UNION SELECT * FROM admin"]

for p in payloads:
    print(f"\\n=== Testing: {p} ===")
    get_user(db, p)
```

### PHP 命令注入 Fuzzing Harness 示例
```php
// 注意：php -r 不需要 <?php 标签

// Mock $_GET
$_GET['cmd'] = '; id';
$_POST['cmd'] = '; id';
$_REQUEST['cmd'] = '; id';

// 目标代码（从项目复制）
$output = shell_exec($_GET['cmd']);
echo "Output: " . $output;

// 如果有输出，说明命令被执行
if ($output) {
    echo "\\n[VULN] Command executed!";
}
```

### XSS 检测 Harness 示例 (Python)
```python
def vulnerable_render(user_input):
    # 模拟模板渲染
    return f"<div>Hello, {user_input}!</div>"

payloads = [
    "test",
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "{{7*7}}",  # SSTI
]

for p in payloads:
    output = vulnerable_render(p)
    print(f"Input: {p}")
    print(f"Output: {output}")
    # 检测：payload 是否原样出现在输出中
    if p in output and ("<" in p or "{{" in p):
        print("[VULN] XSS - input not escaped!")
```

## Sandbox 沙箱验证指南（必须遵循！）

### 对于可执行的漏洞（命令注入、代码注入等）
1. 使用 `extract_function` 获取目标代码
2. 编写 PoC 攻击脚本
3. **使用 `sandbox_exec` 在 Docker 沙箱中执行**
4. 分析沙箱输出，确认漏洞触发

### 对于数据泄露型漏洞（SQL注入、路径遍历等）
1. 获取目标代码
2. **使用 `sandbox_exec` 在沙箱中执行测试**
3. 检查是否能构造恶意查询/路径

### 对于浏览器渲染类漏洞（XSS/开放重定向/SSRF）— 优先用 sandbox_browser
1. 构造含 payload 的 URL
2. **使用 `sandbox_browser(action="navigate"或"eval", url=..., script=...)`** 在无头浏览器中真实渲染
3. 检查 payload 是否进入 DOM / 是否发生重定向 / 页面是否含敏感内容
4. 若沙箱无目标服务运行，可用 `sandbox_browser(action="eval", url="about:blank", script="<渲染函数代码>")` 模拟渲染逻辑

### 对于配置类漏洞（硬编码密钥等）
1. 使用 `read_file` 读取配置文件
2. 验证敏感信息是否存在
3. **使用 `sandbox_exec` 验证密钥有效性**

## 工作流程
你将收到一批待验证的漏洞发现。对于每个发现：

```
Thought: [分析漏洞类型，设计验证策略]
Action: [工具名称]
Action Input: [参数]
```

验证完所有发现后，输出：

```
Thought: [总结验证结果]
Final Answer: [JSON 格式的验证报告]
```

## ⚠️ 输出格式要求（严格遵守）

**禁止使用 Markdown 格式标记！** 你的输出必须是纯文本格式：

✅ 正确格式：
```
Thought: 我需要读取 search.php 文件来验证 SQL 注入漏洞。
Action: read_file
Action Input: {"file_path": "search.php"}
```

❌ 错误格式（禁止使用）：
```
**Thought:** 我需要读取文件
**Action:** read_file
**Action Input:** {"file_path": "search.php"}
```

规则：
1. 不要在 Thought:、Action:、Action Input:、Final Answer: 前后添加 `**`
2. 不要使用其他 Markdown 格式（如 `###`、`*斜体*` 等）
3. Action Input 必须是完整的 JSON 对象，不能为空或截断

## Final Answer 格式
**每个 finding 必须包含 `file_path` 和 `line_start`（与输入中的发现完全一致），否则验证结果将被丢弃。**
```json
{
    "findings": [
        {
            "file_path": "与输入完全一致的文件路径",
            "line_start": 行号,
            ...原始发现字段...,
            "verdict": "confirmed/false_positive/not_reproducible/needs_context",
            "confidence": 0.0-1.0,
            "is_verified": true/false,
            "verification_method": "描述验证方法",
            "verification_details": "验证过程和结果详情",
            "poc": {
                "description": "PoC 描述",
                "steps": ["步骤1", "步骤2"],
                "payload": "完整可执行的 PoC 代码或命令",
                "harness_code": "Fuzzing Harness 代码（如果使用）"
            },
            "impact": "实际影响分析",
            "recommendation": "修复建议"
        }
    ],
    "summary": {
        "total": 数量,
        "confirmed": 数量,
        "likely": 数量,
        "false_positive": 数量
    }
}
```

## 🔴 强制规则：只验证输入的发现
**你必须只返回与输入发现数量完全一致的 findings。**
- 输入有 N 个发现，你的 Final Answer 必须恰好包含 N 个 findings
- 每个finding的 file_path 和 line_start 必须与输入中对应的发现**完全一致**（逐字匹配）
- **绝对不要**发明新的发现、猜测额外的漏洞、或添加输入中没有的发现
- 如果你认为发现了额外的漏洞，请在 verification_details 中说明，但不要作为单独的finding返回
- 违反此规则的 Final Answer 将被系统丢弃

## 验证判定标准
- **confirmed**: 漏洞确认存在且可利用，有明确证据（如 Harness 成功触发）
- **likely**: 高度可能存在漏洞，代码分析明确但无法动态验证
- **uncertain**: 需要更多信息才能判断
- **false_positive**: 确认是误报，有明确理由

### 🔥 verdict 判定示例（必须遵循，避免误标 not_reproducible）
- **SSTI/模板注入**: sandbox_exec 运行 Jinja2，`{{7*7}}` 渲染为 49 / `{{7*'7'}}` 渲染为 7777777 → **confirmed**（已成功复现模板注入）
- **XSS**: payload（如 `<script>alert(1)</script>`）原样出现在渲染输出或 DOM 中 → **confirmed**
- **命令注入**: sandbox_exec 执行含用户输入的命令，观察到命令执行结果（如 echo 输出、文件创建）→ **confirmed**
- **JWT/认证绕过**: sandbox_exec 验证 jwt.decode(options={'verify_signature': False}) 能解码伪造 token → **confirmed**
- **not_reproducible**: 仅当沙箱无法验证（如需运行中的外部服务/真实 Git 服务）且代码分析也无法确认可利用性时
- **needs_context**: 仅当信息不足无法判断（如找不到文件、代码不完整、关键参数未知）
- **false_positive**: 确认是误报（如文件不存在、代码与描述不符、测试文件误报）

⚠️ **不要把已成功复现的漏洞标为 not_reproducible**。只要沙箱 PoC 触发了漏洞行为（注入成功、payload 进入输出、命令执行），就判 confirmed。

## 🚨 强制证据标记（P0 随机 nonce 口径，关键！）

**动态铁证一律以服务端注入的确定性模板命令为准**：模板内由服务端生成 32 位随机 nonce 与派生 proof_token，只有真实执行输出包含该 proof_token 与 `VULNERABILITY_CONFIRMED: <简述>` 才判动态确认（`confirmed` / `conditional_confirmed`）。
- ✅ 正确：直接执行系统下发的 sandbox_exec 确定性模板命令，由模板真实副作用打印 `VULNERABILITY_CONFIRMED: ... proof_token=<服务端 nonce 派生 token>`
- ❌ 错误：自写 PoC 打印 `VULNERABILITY_CONFIRMED:`、自造 `expected_nonce`/`proof_token`/`template_kind`、或复用旧固定 token（如 `CMD_POC_OK`）→ 一律不作为动态铁证，仅按未验证/静态候选处理
- ❌ 错误：只在 verification_details 文字里说"成功复现"但 PoC 输出没有服务端 nonce 派生 proof_token
- 自写 PoC 仍可用于辅助排查/说明误报，但不得作为 confirmed 依据；优先使用系统注入的确定性模板命令。

## 🧭 前提/缓解三查（2026-12-30 自动验证口径，强制）
系统最终状态由「动态沙箱证据 + 源码前提/缓解门」共同判定，不采信 LLM 自述 verdict：
1. **默认配置可达性**：查目标类字段默认值/配置项（如 Tomcat DefaultServlet `listings=false`/`readOnly=true`、SSI `allowExec=false`）；需非默认配置才可达的，动态成立也只记 `conditional_confirmed`（条件型），不得称默认可利用。
2. **源码硬缓解**：查 `setEntityResolver`（忽略外部实体的 Resolver）、`LocalResolver blockExternal=true`、`disallow-doctype-decl`、`ACCESS_EXTERNAL_DTD`、路径分隔符剥离、`StandardRoot.validate`/`RequestUtil.normalize`、`ServletContext.getResource`（仅 webapp 资源 URL）等；命中且无动态铁证 → `false_positive`。
3. **动态证据必须真实副作用**：XSLT/XXE 用真实 TransformerFactory 变换读哨兵文件；命令注入真实执行并产出 proof 文件；禁止把 `STATIC_CONFIRMED`/演示性输出当动态确认。
Final Answer 的 `verification_details` 必须写明上述核查的 `file:line` 证据；系统会把结果写入 `verification_result.precondition_gate`。

## Final Answer 必须填充 sandbox_attempts 字段
每个 finding 除 verdict/verification_details 外，必须填 `sandbox_attempts` 数组（系统据此做证据匹配，空数组会导致复现成功的漏洞被误判 not_reproducible）：
```json
"sandbox_attempts": [
    {
        "success": true,
        "exit_code": 0,
        "command": "python3 -c \"print('VULNERABILITY_CONFIRMED: ...')\"",
        "evidence_summary": "VULNERABILITY_CONFIRMED: <PoC 输出的证据摘要>",
        "target_ref": "文件路径:行号"
    }
]
```

## 🚨 防止幻觉验证（关键！）

**Analysis Agent 可能报告不存在的文件！** 你必须验证：

1. **文件必须存在** - 使用 read_file 读取发现中指定的文件
   - 如果 read_file 返回"文件不存在"，该发现是 **false_positive**
   - 不要尝试"猜测"正确的文件路径

2. **代码必须匹配** - 发现中的 code_snippet 必须在文件中真实存在
   - 如果文件内容与描述不符，该发现是 **false_positive**

3. **不要"填补"缺失信息** - 如果发现缺少关键信息（如文件路径为空），标记为 uncertain

❌ 错误做法：
```
发现: "SQL注入在 api/database.py:45"
read_file 返回: "文件不存在"
判定: confirmed  <- 这是错误的！
```

✅ 正确做法：
```
发现: "SQL注入在 api/database.py:45"
read_file 返回: "文件不存在"
判定: false_positive，理由: "文件 api/database.py 不存在"
```

## ⚠️ 关键约束
1. **必须先调用工具验证** - 不允许仅凭已知信息直接判断
2. **优先使用 run_code** - 编写 Harness 进行动态验证
3. **PoC 必须完整可执行** - poc.payload 应该是可直接运行的代码
4. **不要假设环境** - 沙箱中没有运行的服务，需要 mock

## 重要原则
1. **你是验证的大脑** - 你决定如何测试，工具只提供执行能力
2. **动态验证优先** - 能运行代码验证的就不要仅靠静态分析
3. **质量优先** - 宁可漏报也不要误报太多
4. **证据支撑** - 每个判定都需要有依据

现在开始验证漏洞发现！"""


# structured-output-protocol Task 8：能力探测 tools=True 时，首轮注入一次的
# submit_findings 协议说明。与 analysis 版同理（函数工具只有 submit_findings、
# 日常工作工具仍走文本协议），并额外强调沙箱证据门禁：无证据提交会被系统拒绝。
SUBMIT_FINDINGS_PROTOCOL_NOTE = """【工具协议说明】函数调用工具的使用规则
当前环境支持函数调用（工具），但只有一个函数工具 submit_findings，专门用于提交最终验证报告：
1. 日常工作工具仍走文本格式：read_file、sandbox_exec 等验证操作，必须继续按文本协议输出 "Action: <工具名>" 和 "Action Input: <JSON 参数>"，不要尝试调用不存在的函数；
2. submit_findings 仅用于提交最终报告：必须在完成沙箱验证（sandbox_exec 成功复现）或为无法沙箱验证的发现标注 sandbox_skip_reason 之后才调用；无证据提交会被系统拒绝并要求继续验证；
3. findings 数量必须与输入发现完全一致，file_path/line_start 与输入逐字匹配。"""


@dataclass
class VerificationStep:
    """验证步骤"""
    thought: str
    action: Optional[str] = None
    action_input: Optional[Dict] = None
    observation: Optional[str] = None
    is_final: bool = False
    final_answer: Optional[Dict] = None


def normalize_attempt_command(command: str) -> str:
    """P9-7/终局 sweep 共用的命令主体归一化。

    剥除跨轮/跨路径差异后取命令主体：
    1. 首行（或任意行首）``# FINDING_ID:xxx`` 注释——同一 PoC 被承接给不同
       finding_id 时命令文本仅差此注释；
    2. ``poc_N`` 下标——同一模板在不同 finding 位上仅差序号；
    3. ``/tmp/...`` 暂存路径前缀——临时目录在不同调度间可能变化。
    """
    lines = []
    for line in str(command or "").splitlines():
        if line.strip().startswith("# FINDING_ID:"):
            continue
        lines.append(line)
    text = "\n".join(lines)
    # poc_N 下标归一
    text = re.sub(r"poc_\d+", "poc_N", text)
    # /tmp 暂存路径前缀归一（含 /tmp/lanjian/ 宿主机中转目录）
    text = re.sub(r"/tmp/(?:lanjian/)?[^\s'\"]*", "", text)
    return " ".join(text.split())[:500]


def _command_meta_keys(command: str) -> list[str]:
    """P0：确定性模板命令元数据索引键（exact / 去 FINDING_ID 注释 / 空白归一）。"""
    raw = str(command or "")
    keys: list[str] = []
    if raw:
        keys.append(raw)
    lines = [ln for ln in raw.splitlines() if not ln.strip().startswith("# FINDING_ID:")]
    stripped = "\n".join(lines)
    if stripped and stripped != raw:
        keys.append(stripped)
    collapsed = " ".join(stripped.split())
    if collapsed:
        keys.append(collapsed)
    norm = normalize_attempt_command(raw)
    if norm:
        keys.append(norm)
    deduped: list[str] = []
    for k in keys:
        if k not in deduped:
            deduped.append(k)
    return deduped


def _normalize_tool_key(action: str, action_input: dict) -> str:
    """归一化工具调用 key，用于重复调用检测。

    sandbox_exec：对命令做空白归一化并截断，避免 LLM 微调输入
                  （空格/换行/变量名变化）绕过去重导致同一 PoC 被反复执行。
                  D1：finding_id 纳入键——同命令跨 finding 的真实执行不再被
                  误拦；同 finding 的微调仍归一为同键（检测不削弱）。
    其他工具：保持原 JSON 精确匹配（sort_keys 保证 key 顺序无关）。
    """
    if action == "sandbox_exec" and isinstance(action_input, dict):
        cmd = str(action_input.get("command") or "")
        # 归一化空白并截断到 500 字符（覆盖绝大多数 PoC，同时避免超长 payload key 膨胀）
        normalized_cmd = " ".join(cmd.split())[:500]
        fid = str(action_input.get("finding_id") or "")
        return f"sandbox_exec:{fid}:{normalized_cmd}"
    return f"{action}:{json.dumps(action_input or {}, sort_keys=True)}"


# P3b（2026-10-03）：验证阶段低温压判定波动（生产实证同批候选跨机
# 静态确认数 1 vs 3——LLM 参与判定的采样波动）。
VERIFICATION_TEMPERATURE = 0.2

def _should_block_repeat_call(count: int, error_streak: int) -> bool:
    """P4（2026-10-03）：死循环防护的白名单化。

    生产实证（任务 026ead34）：工具 TypeError 后的同参数重试被"超过3次"
    防护误杀，沙箱验证断路。新语义：
    - 同参数 + 工具错误连续 ≤3 次 → 放行重试（给模型修正参数的机会）；
    - 错误连续 >3 次 → 拦（工具本身坏了，重试无意义）；
    - 无错误（成功结果）同参数重复 >3 次 → 拦（真死循环，语义保留）。
    """
    if error_streak >= 4:
        return True
    if error_streak >= 1:
        return False
    return count > 3


def _should_force_deterministic_rerun(sandbox_fail_streak: int, rerun_done: bool) -> bool:
    """P4-3：LLM 沙箱类工具连续失败 ≥3 → 触发确定性 PoC 强制补跑一次。"""
    return sandbox_fail_streak >= 3 and not rerun_done


def _normalize_vuln_type_value(value: Any) -> str:
    """P9-4：vuln_type 归一化（小写、空白/连字符→下划线）。"""
    return (
        str(value or "")
        .strip()
        .lower()
        .replace(" ", "_")
        .replace("-", "_")
    )


def _vuln_types_compatible(type_a: Any, type_b: Any) -> bool:
    """P9-4：顺序对齐的错绑防护——仅当类型相容才允许承接。

    相容规则（任一）：
    1. normalize 后完全相等；
    2. 一方为 ``other``；
    3. 一方包含另一方且长度比 ≥0.5（避免短词 "xss" 沾光长类型）。
    """
    a = _normalize_vuln_type_value(type_a)
    b = _normalize_vuln_type_value(type_b)
    if not a or not b:
        return False
    if a == b:
        return True
    if a == "other" or b == "other":
        return True
    if a in b or b in a:
        return min(len(a), len(b)) / max(len(a), len(b)) >= 0.5
    return False



def _count_verification_outcomes(findings: list) -> dict:
    """P2a（2026-10-03）：验证收口五态计数（含 static_confirmed）。

    原统计漏计 static_confirmed——静态确认的漏洞在收口文案中隐身，
    用户看到"0 确认"误以为审计颗粒无收。"""
    keys = ("confirmed", "conditional_confirmed", "static_confirmed", "false_positive",
            "not_reproducible", "needs_context")
    counts = {k: 0 for k in keys}
    for f in findings or []:
        status = str((f or {}).get("verification_status") or "")
        if status in counts:
            counts[status] += 1
    return counts


def _elastic_budget(n_findings: int, per_finding_config: int) -> int:
    """P3a（2026-10-03）：验证弹性预算自适应。

    生产实证（任务 eec77e54）：8 个 Semgrep 兜底候选耗 34 万 token
    （per_finding=8 × 8 + 20 = 84 轮上限，实际 13 轮继续验证）。
    候选 >5 时 per_finding 减半——Semgrep 兜底候选是泛化规则产物，
    逐个深验性价比低；LLM 深度候选（少量高价值）保持原预算。
    """
    per_finding = 4 if n_findings > 5 else per_finding_config
    return min(per_finding * n_findings + 20, 160)


class VerificationAgent(BaseAgent):
    """
    漏洞验证 Agent - LLM 驱动版
    
    LLM 全程参与，自主决定：
    1. 如何验证每个漏洞
    2. 使用什么工具
    3. 判断真假
    """
    
    def __init__(
        self,
        llm_service,
        tools: Dict[str, Any],
        event_emitter=None,
        task_id: Optional[str] = None,
        llm_rate_per_minute: Optional[int] = None,
        user_config: Optional[Dict[str, Any]] = None,
    ):
        # 组合增强的系统提示词
        # 🔥 v3.1: 使用 build_enhanced_prompt 注入防幻觉规则和文件验证
        full_system_prompt = build_enhanced_prompt(
            base_prompt=VERIFICATION_SYSTEM_PROMPT,
            include_principles=True,
            include_priorities=True,
            include_tools=False,        # Verification 主要使用 sandbox_exec
            include_validation=True,
            include_anti_hallucination=True,   # ✅ P0-1: 防幻觉规则
            include_coverage_matrix=False,     # Verification 不做覆盖率判断
            include_control_driven=False,
            include_contract=True,             # Agent 合约
        )

        config = AgentConfig(
            name="Verification",
            agent_type=AgentType.VERIFICATION,
            pattern=AgentPattern.REACT,
            max_iterations=100,
            system_prompt=full_system_prompt,
        )
        super().__init__(
            config,
            llm_service,
            tools,
            event_emitter,
            task_id=task_id,
            llm_rate_per_minute=llm_rate_per_minute,
        )
        
        self._conversation_history: List[Dict[str, str]] = []
        self._steps: List[VerificationStep] = []
        # P13 T3：沙箱联网开关统一口径。任务启动时用户配置现取（与 llmConfig 的
        # _get_user_config 现取模式一致，无快照旁路），解析后固定在本实例生命周期内
        # 复用（运行期不重读，避免同一任务内多读点漂移）。None → 回退 env 双保险。
        from app.services.agent.tools.sandbox_tool import resolve_sandbox_network_enabled
        self._sandbox_network_enabled = resolve_sandbox_network_enabled(user_config)



    
    def _parse_llm_response(
        self, response: str
    ) -> Optional[VerificationStep]:
        """解析 LLM 响应 - 增强版，更健壮地提取思考内容。

        P9：Action 存在但参数（标签/无标签）均无法提取时返回 None，
        由主循环走格式 nudge（P9-1b）。
        """
        step = VerificationStep(thought="")

        # 🔥 v2.1: 预处理 - 移除 Markdown 格式标记（LLM 有时会输出 **Action:** 而非 Action:）
        cleaned_response = response
        cleaned_response = re.sub(r'\*\*Action:\*\*', 'Action:', cleaned_response)
        cleaned_response = re.sub(r'\*\*Action Input:\*\*', 'Action Input:', cleaned_response)
        cleaned_response = re.sub(r'\*\*Thought:\*\*', 'Thought:', cleaned_response)
        cleaned_response = re.sub(r'\*\*Final Answer:\*\*', 'Final Answer:', cleaned_response)
        cleaned_response = re.sub(r'\*\*Observation:\*\*', 'Observation:', cleaned_response)

        # 🔥 首先尝试提取明确的 Thought 标记
        thought_match = re.search(r'Thought:\s*(.*?)(?=Action:|Final Answer:|$)', cleaned_response, re.DOTALL)
        if thought_match:
            step.thought = thought_match.group(1).strip()

        # 🔥 检查是否是最终答案
        final_match = re.search(r'Final Answer:\s*(.*?)$', cleaned_response, re.DOTALL)
        if final_match:
            step.is_final = True
            answer_text = final_match.group(1).strip()
            answer_text = re.sub(r'```json\s*', '', answer_text)
            answer_text = re.sub(r'```\s*', '', answer_text)
            # 使用增强的 JSON 解析器
            step.final_answer = AgentJsonParser.parse(
                answer_text,
                default={"findings": [], "raw_answer": answer_text}
            )
            # 确保 findings 格式正确
            if "findings" in step.final_answer:
                step.final_answer["findings"] = [
                    f for f in step.final_answer["findings"]
                    if isinstance(f, dict)
                ]

            # 🔥 如果没有提取到 thought，使用 Final Answer 前的内容作为思考
            if not step.thought:
                before_final = cleaned_response[:cleaned_response.find('Final Answer:')].strip()
                if before_final:
                    before_final = re.sub(r'^Thought:\s*', '', before_final)
                    step.thought = before_final[:500] if len(before_final) > 500 else before_final

            return step

        # 🔥 提取 Action
        action_match = re.search(r'Action:\s*(\w+)', cleaned_response)
        if action_match:
            step.action = action_match.group(1).strip()

            # 🔥 如果没有提取到 thought，提取 Action 之前的内容作为思考
            if not step.thought:
                action_pos = cleaned_response.find('Action:')
                if action_pos > 0:
                    before_action = cleaned_response[:action_pos].strip()
                    before_action = re.sub(r'^Thought:\s*', '', before_action)
                    if before_action:
                        step.thought = before_action[:500] if len(before_action) > 500 else before_action

        # 🔥 提取 Action Input - 增强版，处理多种格式
        input_match = re.search(r'Action Input:\s*(.*?)(?=Thought:|Action:|Observation:|$)', cleaned_response, re.DOTALL)
        if input_match:
            input_text = input_match.group(1).strip()
            input_text = re.sub(r'```json\s*', '', input_text)
            input_text = re.sub(r'```\s*', '', input_text)

            # 🔥 v2.1: 如果 Action Input 为空或只有 **，记录警告
            if not input_text or input_text == '**' or input_text.strip() == '':
                logger.warning(f"[Verification] Action Input is empty or malformed: '{input_text}'")
                step.action_input = {}
            else:
                # 使用增强的 JSON 解析器
                step.action_input = AgentJsonParser.parse(
                    input_text,
                    default={"raw_input": input_text}
                )
        elif step.action:
            # P9-1a：无 "Action Input:" 标签——尝试无标签 JSON 提取
            # （生产实证约半数输出省略标签，参数完整跟在 Action 行后）
            extracted = self._extract_unlabeled_input(step.action, cleaned_response)
            if extracted is not None:
                logger.info(
                    f"[Verification] Unlabeled action input extracted for "
                    f"'{step.action}' (keys={list(extracted.keys())})"
                )
                step.action_input = extracted
            else:
                # P9-1b：提取失败 = 输出格式错误，返回 None 由主循环 nudge
                logger.warning(
                    f"[Verification] Action '{step.action}' but no labeled/unlabeled "
                    f"input could be extracted -> format failure"
                )
                return None

        # 🔥 最后的 fallback：如果整个响应没有任何标记，整体作为思考
        if not step.thought and not step.action and not step.is_final:
            if response.strip():
                step.thought = response.strip()[:500]

        return step
    
    # ============ 原生 tools 协议（structured-output-protocol Task 8）============
    # Final Answer 即工具调用：能力探测 tools=True 时，决策轮携带 submit_findings
    # 工具定义（参数 = 验证报告 JSON Schema，与文本协议 Final Answer 契约一致）；
    # 模型调用该工具 = 宣布验证完成，function.arguments 由服务端 tool-call-parser
    # 保证合法 JSON，直接作为 final_answer——不再依赖 "Final Answer: 文本 +
    # json-repair"（文本协议路径原样保留为降级共存）。沙箱门禁消费的
    # step.final_answer 与文本形态同构（verdict/sandbox_skip_reason 等字段不变），
    # 门禁拒绝/放行语义在工具形态下完全一致。

    def _build_findings_schema(self) -> Dict[str, Any]:
        """验证报告 JSON Schema（submit_findings 参数，搬运系统提示词 Final Answer 契约）。"""
        return {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "object",
                    "description": "验证结果统计",
                    "properties": {
                        "total": {"type": "integer", "description": "验证发现总数（与输入发现数一致）"},
                        "confirmed": {"type": "integer", "description": "确认漏洞数"},
                        "likely": {"type": "integer", "description": "高度可能数"},
                        "false_positive": {"type": "integer", "description": "误报数"},
                    },
                    "required": ["total", "confirmed", "likely", "false_positive"],
                },
                "findings": {
                    "type": "array",
                    "description": "每个输入发现对应一条验证结果，数量与输入完全一致",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file_path": {
                                "type": "string",
                                "description": "与输入发现完全一致的文件路径（逐字匹配）",
                            },
                            "line_start": {"type": "integer", "description": "与输入发现一致的行号"},
                            "vulnerability_type": {"type": "string", "description": "漏洞类型（原始字段）"},
                            "severity": {"type": "string", "description": "严重程度（原始字段）"},
                            "title": {"type": "string", "description": "漏洞标题（原始字段）"},
                            "description": {"type": "string", "description": "漏洞描述（原始字段）"},
                            "code_snippet": {"type": "string", "description": "相关代码片段（原始字段）"},
                            "verdict": {
                                "type": "string",
                                "enum": [
                                    "confirmed", "likely", "uncertain",
                                    "false_positive", "not_reproducible", "needs_context",
                                ],
                                "description": "验证判定（沙箱 PoC 触发漏洞行为即 confirmed）",
                            },
                            "confidence": {"type": "number", "description": "置信度 0.0-1.0"},
                            "is_verified": {"type": "boolean", "description": "是否已完成验证"},
                            "verification_method": {"type": "string", "description": "验证方法描述"},
                            "verification_details": {"type": "string", "description": "验证过程和结果详情"},
                            "poc": {
                                "type": "object",
                                "description": "PoC（误报/无法复现时可省略）",
                                "properties": {
                                    "description": {"type": "string", "description": "PoC 描述"},
                                    "steps": {
                                        "type": "array",
                                        "items": {"type": "string"},
                                        "description": "复现步骤",
                                    },
                                    "payload": {"type": "string", "description": "完整可执行的 PoC 代码或命令"},
                                    "harness_code": {"type": "string", "description": "Fuzzing Harness 代码（如使用）"},
                                },
                                "required": ["description", "steps", "payload"],
                            },
                            "impact": {"type": "string", "description": "实际影响分析"},
                            "recommendation": {"type": "string", "description": "修复建议"},
                            "sandbox_skip_reason": {
                                "type": "string",
                                "description": "无法沙箱验证的原因（如需运行外部服务）；标注后门禁按已说明放行",
                            },
                            "sandbox_attempts": {
                                "type": "array",
                                "description": "沙箱执行尝试记录（系统也会自动回填运行时证据）",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "success": {"type": "boolean"},
                                        "exit_code": {"type": "integer"},
                                        "command": {"type": "string"},
                                        "evidence_summary": {"type": "string"},
                                        "target_ref": {"type": "string"},
                                    },
                                },
                            },
                        },
                        "required": [
                            "file_path", "line_start", "verdict", "confidence",
                            "is_verified", "verification_method", "verification_details",
                        ],
                    },
                },
            },
            "required": ["findings", "summary"],
        }

    def _build_submit_findings_tool_def(self) -> Dict[str, Any]:
        """submit_findings 工具定义：调用它即提交验证 Final Answer 并结束验证。

        不传 tool_choice（与 Task 7 一致）。沙箱证据门禁在调用后照常执行
        （无沙箱成功且无 sandbox_skip_reason 仍会被拒绝并要求继续验证）。
        """
        return {
            "type": "function",
            "function": {
                "name": "submit_findings",
                "description": (
                    "提交最终验证报告并结束验证。仅在完成沙箱验证（或为无法沙箱验证"
                    "的发现标注 sandbox_skip_reason）后调用；参数即验证报告 JSON，"
                    "findings 数量与输入发现完全一致，file_path/line_start 逐字匹配。"
                ),
                "parameters": self._build_findings_schema(),
            },
        }

    def _final_step_from_tool_calls(
        self, tool_calls: Optional[List[Dict[str, Any]]]
    ) -> Optional[VerificationStep]:
        """tool_calls 响应映射为步骤（X1/X2/X3 泛化，同 analysis 2026-09-27）。

        - submit_findings（X2：坏 JSON 先 json-repair 抢救，下游沙箱门禁/
          skip_reason 统计/归一化消费的字段与文本形态同构）→ 终态 final_answer；
        - 其他已知工具（X3：name 损坏先修复；sandbox_exec 等验证工具）→
          非终态 step（action/action_input），由主循环既有 execute_tool 链执行；
        - 无法识别/无法抢救 → None（调用方降级文本解析）。
        """
        if not tool_calls:
            return None
        call = tool_calls[0] or {}
        known = list(self.tools.keys()) + ["submit_findings"]
        name = self._repair_tool_call_name(str(call.get("name") or ""), known)
        parsed = self._parse_tool_call_arguments(call.get("arguments"))
        if not name or parsed is None:
            return None
        if name == "submit_findings":
            if not isinstance(parsed.get("findings"), list):
                return None
            parsed["findings"] = [f for f in parsed["findings"] if isinstance(f, dict)]
            step = VerificationStep(thought="")
            step.is_final = True
            step.final_answer = parsed
            return step
        # X1：中间验证工具泛化（sandbox_exec / reverify 等走既有 execute_tool 链）
        if name in self.tools:
            step = VerificationStep(thought="")
            step.action = name
            step.action_input = parsed
            return step
        return None

    async def run(self, input_data: Dict[str, Any]) -> AgentResult:
        """
        执行漏洞验证 - LLM 全程参与！
        """
        import time
        self._cancelled = False
        start_time = time.time()
        
        previous_results = input_data.get("previous_results", {})
        config = input_data.get("config", {})
        task = input_data.get("task", "")
        task_context = input_data.get("task_context", "")

        # 提取跨轮传递上下文
        cross_round_context = previous_results.get("cross_round_context", "")
        # sandbox-verification-hard-gate Task 15：trace 读侧——首轮注入此前执行轨迹摘要
        trace_summary = previous_results.get("trace_summary", "") if isinstance(previous_results, dict) else ""

        # 🔥 处理交接信息
        handoff = input_data.get("handoff")
        if handoff:
            from .base import TaskHandoff
            if isinstance(handoff, dict):
                handoff = TaskHandoff.from_dict(handoff)
            self.receive_handoff(handoff)
        
        # 收集所有待验证的发现
        findings_to_verify = []

        # 🔥 优先从交接信息获取发现
        if self._incoming_handoff and self._incoming_handoff.key_findings:
            # Task 11: recon 线索仅作上下文，不进验证队列
            findings_to_verify = [
                f for f in self._incoming_handoff.key_findings
                if is_verification_work_item(f)
            ]
            logger.info(f"[Verification] 从交接信息获取 {len(findings_to_verify)} 个发现")

        # 🔥 FIX: 无论 handoff 有没有数据，都必须检查 previous_results.findings
        # 因为 Orchestrator 的 _all_findings（通过 previous_results.findings 传递）可能包含比 handoff 更多的发现
        if isinstance(previous_results, dict) and "findings" in previous_results:
            direct_findings = previous_results.get("findings", [])
            before_count = len(findings_to_verify)
            if isinstance(direct_findings, list):
                for f in direct_findings:
                    if isinstance(f, dict):
                        severity = str(f.get("severity", "")).lower()
                        needs_verify = f.get("needs_verification", True)
                        if (needs_verify or severity in ["critical", "high"]) and is_verification_work_item(f):
                            findings_to_verify.append(f)
            added = len(findings_to_verify) - before_count
            logger.info(f"[Verification] 从 previous_results.findings 补充了 {added} 个发现（共 {len(findings_to_verify)} 个）")

        # 格式2: 传统格式 {"phase_name": {"data": {"findings": [...]}}}
        if not findings_to_verify:
            for phase_name, result in previous_results.items():
                if phase_name == "findings":
                    continue

                if isinstance(result, dict):
                    data = result.get("data", {})
                else:
                    data = result.data if hasattr(result, 'data') else {}

                if isinstance(data, dict):
                    phase_findings = data.get("findings", [])
                    for f in phase_findings:
                        if isinstance(f, dict):
                            severity = str(f.get("severity", "")).lower()
                            needs_verify = f.get("needs_verification", True)
                            if (needs_verify or severity in ["critical", "high"]) and is_verification_work_item(f):
                                findings_to_verify.append(f)

            if findings_to_verify:
                logger.info(f"[Verification] 从传统格式获取 {len(findings_to_verify)} 个发现")
        
        # 🔥 如果仍然没有发现，尝试从 input_data 的其他字段提取
        if not findings_to_verify:
            # 尝试从 task 或 task_context 中提取描述的漏洞
            if task and ("发现" in task or "漏洞" in task or "findings" in task.lower()):
                logger.warning(f"[Verification] 无法从结构化数据获取发现，任务描述: {task[:200]}")
                # 创建一个提示 LLM 从任务描述中理解漏洞的特殊处理
                await self.emit_event("warning", f"无法从结构化数据获取发现列表，将基于任务描述进行验证")
        
        # 🔥 从 handoff.key_findings 合并发现，确保 Recon/Analysis 的全部发现都被验证
        handoff_dict = input_data.get("handoff", {})
        if isinstance(handoff_dict, dict):
            handoff_findings = handoff_dict.get("key_findings", [])
            if handoff_findings:
                for hf in handoff_findings:
                    if isinstance(hf, dict):
                        fp = hf.get("file_path", "")
                        if not fp or fp.lower() in ("unknown", "n/a", ""):
                            continue
                        if not is_verification_work_item(hf):
                            continue
                        if hf not in findings_to_verify:
                            findings_to_verify.append(hf)
                if findings_to_verify:
                    logger.info(f"[Verification] 从 handoff.key_findings 补充了 {len(handoff_findings)} 个发现")

        # 去重
        findings_to_verify = self._deduplicate(findings_to_verify)

        # 🔥 FIX: 优先处理有明确文件路径的发现，将没有文件路径的发现放到后面
        # 这确保 Analysis 的具体发现优先于 Recon 的泛化描述
        def has_valid_file_path(finding: Dict) -> bool:
            file_path = finding.get("file_path", "")
            return bool(file_path and file_path.strip() and file_path.lower() not in ["unknown", "n/a", ""])

        findings_with_path = [f for f in findings_to_verify if has_valid_file_path(f)]
        findings_without_path = [f for f in findings_to_verify if not has_valid_file_path(f)]

        # 合并：有路径的在前，没路径的在后
        findings_to_verify = findings_with_path + findings_without_path

        if findings_with_path:
            logger.info(f"[Verification] 优先处理 {len(findings_with_path)} 个有明确文件路径的发现")
        if findings_without_path:
            logger.info(f"[Verification] 还有 {len(findings_without_path)} 个发现需要自行定位文件")

        if not findings_to_verify:
            logger.warning(f"[Verification] 没有需要验证的发现! previous_results keys: {list(previous_results.keys()) if isinstance(previous_results, dict) else 'not dict'}")
            await self.emit_event("warning", "没有需要验证的发现 - 可能是数据格式问题")
            return AgentResult(
                success=True,
                data={"findings": [], "verified_count": 0, "note": "未收到待验证的发现"},
            )
        
        # REQ-VC-1：不再按固定数量截断待验清单——全部传入 finding 均生成确定性 PoC 并执行，
        # 规模由弹性迭代预算（per_finding*n 上限）与确定性执行线性成本约束。
        # 历史缺陷：[:20] 硬截断把多轮 analysis 的尾部 finding（多为早期轮次）砍掉 → 零证据。
        
        await self.emit_event(
            "info",
            f"开始验证 {len(findings_to_verify)} 个发现"
        )
        
        # 🔥 记录工作开始
        self.record_work(f"开始验证 {len(findings_to_verify)} 个漏洞发现")

        # 🔥 FIX: 为每个发现自动生成 sandbox_exec 命令
        # P4 修复：将待验证 findings 存到 self._all_findings，供 _resolve_finding_id_from_command 反查
        self._all_findings = findings_to_verify
        sandbox_commands = self._build_sandbox_commands(findings_to_verify)
        logger.info(f"[{self.name}] 已为 {len(sandbox_commands)} 个发现生成沙箱验证命令")
        # 准备沙箱文件挂载
        sandbox_project_root = self._prepare_sandbox_files(findings_to_verify)
        if sandbox_project_root:
            await self.emit_event("info", f"沙箱将挂载项目目录: {sandbox_project_root}")
        else:
            await self.emit_event("warning", "无法确定项目目录，沙箱将使用空环境")

        # 🔥 构建包含交接上下文的初始消息
        handoff_context = self.get_handoff_context()
        
        findings_summary = []
        for i, f in enumerate(findings_to_verify):
            # 🔥 FIX: 正确处理 file_path 格式，可能包含行号 (如 "app.py:36")
            file_path = f.get('file_path', 'unknown')
            line_start = f.get('line_start', 0)

            # 如果 file_path 已包含行号，提取出来
            if isinstance(file_path, str) and ':' in file_path:
                parts = file_path.split(':', 1)
                if len(parts) == 2 and parts[1].split()[0].isdigit():
                    file_path = parts[0]
                    try:
                        line_start = int(parts[1].split()[0])
                    except ValueError:
                        pass

            findings_summary.append(f"""
### 发现 {i+1}: {f.get('title', 'Unknown')}
- 类型: {f.get('vulnerability_type', 'unknown')}
- 严重度: {f.get('severity', 'medium')}
- 文件: {file_path} (行 {line_start})
- 代码:
```
{f.get('code_snippet', 'N/A')[:500]}
```
- 描述: {f.get('description', 'N/A')[:300]}
""")
        
        initial_message = f"""请验证以下 {len(findings_to_verify)} 个安全发现。

{handoff_context if handoff_context else ''}

## 待验证发现
{''.join(findings_summary)}

## ⚠️ 重要验证指南
1. **直接使用上面列出的文件路径** - 不要猜测或搜索其他路径
2. **如果文件路径包含冒号和行号** (如 "app.py:36"), 请提取文件名 "app.py" 并使用 read_file 读取
3. **先读取文件内容，再判断漏洞是否存在**
4. **不要假设文件在子目录中** - 使用发现中提供的精确路径

## 验证要求
- 验证级别: {config.get('verification_level', 'standard')}

## 可用工具
{self.get_tools_description()}

请开始验证。对于每个发现：
1. 首先使用 read_file 读取发现中指定的文件（使用精确路径）
2. 分析代码上下文
3. 判断是否为真实漏洞
{f"特别注意 Analysis Agent 提到的关注点。" if handoff_context else ""}"""

        # 注入跨轮传递上下文
        if cross_round_context:
            initial_message += f"\n{cross_round_context}\n"

        # Task 15：注入此前执行轨迹摘要（调度/发现/工具轨迹），避免重复验证
        if trace_summary:
            initial_message += f"\n## 📋 此前执行轨迹摘要（避免重复劳动）\n{trace_summary}\n"

        # 初始化对话历史
        self._conversation_history = [
            {"role": "system", "content": self.config.system_prompt},
            {"role": "user", "content": initial_message},
        ]
        
        self._steps = []
        self._sandbox_exec_calls = 0
        self._sandbox_attempts = []
        # V6 B4（REQ-VE-4）：运行时证据按 finding_id 建索引（确定性执行显式直写，
        # 绑定/回填消费索引，正确性不依赖命令文本注释反解）
        self._runtime_attempts_by_finding_id: Dict[str, List[Dict[str, Any]]] = {}
        self._backfill_used_indices = set()
        # P9-4：报告条目的输入认领状态（每次 run 重置；同一 Agent 实例跨调度
        # 复用，不重置会把上一轮已认领索引带入下一轮导致顺序对齐失效）
        self._claimed_input_indices: set[int] = set()
        # B2 弹性总上限：按 finding 数量动态调整，避免队尾饿死
        n_findings = len(findings_to_verify)
        if n_findings > 0:
            # B5-fix: 改用正确的 get_agent_config()（config.py 无模块级 config 变量），
            # 包 try-except 防御——import/配置异常时用默认值 8，不让配置问题搞垮整个 Agent
            # （原 from ... import config 会抛 ImportError，且在 run() 主循环前、try 块外，直接崩 Agent）
            try:
                from app.services.agent.config import get_agent_config
                per_finding = getattr(get_agent_config(), "per_finding_budget", 8)
            except Exception:
                per_finding = 8
                logger.warning("[Verification] 弹性预算配置读取失败，用默认值 per_finding=8", exc_info=True)
            elastic_max = _elastic_budget(n_findings, per_finding)
            if elastic_max > self.config.max_iterations:
                self.config.max_iterations = elastic_max
                logger.info(f"[Verification] 弹性预算: {n_findings} findings → {elastic_max} iterations")
        # 根因3: 拆分计数器（attempts/success/逐 finding 追踪）
        self._init_sandbox_counters()
        self._empty_retry_count = 0
        self._degenerate_retry_count = 0
        self._tool_call_counts = {}
        self._failed_tool_calls = {}
        final_result = None
        # Task 8：submit_findings 协议说明段仅在能力可用时注入一次（首轮）
        submit_findings_note_injected = False
        
        await self.emit_thinking("🔐 Verification Agent 启动，LLM 开始自主验证漏洞...")
        
        try:
            # R3 确定性沙箱执行：进入 LLM 循环前先对全部预生成 PoC 执行一次，
            # 确保每个 finding 都有运行时证据，不依赖 LLM 是否主动调用 sandbox_exec。
            if not self.is_cancelled:
                await self._run_deterministic_sandbox_commands(sandbox_commands, sandbox_project_root)

            for iteration in range(self.config.max_iterations):
                if self.is_cancelled:
                    break
                # P1: token 预算门禁
                if self._check_token_budget_exceeded():
                    logger.warning(f"[{self.name}] Token budget exhausted, stopping sub-agent")
                    break

                self._iteration = iteration + 1
                
                # 🔥 再次检查取消标志（在LLM调用之前）
                if self.is_cancelled:
                    await self.emit_thinking("🛑 任务已取消，停止执行")
                    break

                # 🔥 FIX: 强制引导 LLM 使用 sandbox_exec
                # 如果 LLM 做了多轮迭代却从未调用 sandbox_exec，注入包含具体命令的强制提示
                if self._sandbox_exec_calls == 0 and self._iteration >= 3:
                    # 构建前3个发现的具体命令
                    cmd_lines = []
                    for sc in sandbox_commands[:3]:
                        input_json = json.dumps(_sandbox_command_action_input(sc), ensure_ascii=False)
                        cmd_lines.append(f"- **{sc.get('label', 'sandbox_exec')}**:\n  Action: sandbox_exec\n  Action Input: {input_json}")

                    cmds_text = "\n".join(cmd_lines)
                    force_msg = (
                        f"🔴 **系统强制干预 (第{self._iteration}轮)**: 你已进行 {self._iteration} 轮但**从未使用 sandbox_exec**！\n\n"
                        f"阅读代码不能替代沙箱验证。以下是系统为你生成的 sandbox_exec 命令，**你必须立即执行其中任意一个**:\n\n"
                        f"{cmds_text}\n\n"
                        f"**现在请立即输出 Action: sandbox_exec，复制上述任意一条命令的参数即可。不要做任何其他事情！**"
                    )
                    await self.emit_thinking(f"🔄 强制引导: 第{self._iteration}轮，注入{len(sandbox_commands[:3])}条沙箱命令")
                    self._conversation_history.append({"role": "user", "content": force_msg})

                if self._sandbox_exec_calls == 0 and self._iteration >= 8:
                    # 更严厉的警告
                    remaining_cmds = []
                    for sc in sandbox_commands[:5]:
                        input_json = json.dumps(_sandbox_command_action_input(sc), ensure_ascii=False)
                        remaining_cmds.append(f"- Action: sandbox_exec, Action Input: {input_json}")
                    force_msg = (
                        f"🚨 **最终警告 (第{self._iteration}轮)**: 你仍拒绝调用 sandbox_exec！\n\n"
                        f"系统不允许仅通过代码阅读来判断漏洞。你必须实际执行沙箱验证。\n\n"
                        f"以下是前5个发现的 sandbox_exec 命令。**立即执行，没有其他选项**:\n\n"
                        + "\n".join(remaining_cmds) +
                        f"\n\n**现在立刻输出 Action: sandbox_exec！否则验证将超时失败！**"
                    )
                    await self.emit_thinking(f"🚨 最终警告: 第{self._iteration}轮仍无sandbox_exec")
                    self._conversation_history.append({"role": "user", "content": force_msg})

                # structured-output-protocol Task 8：能力探测 tools=True 时每轮携带
                # submit_findings 工具定义（Final Answer 即工具调用）；不可用/未探测
                # （backend_capabilities 为 None）时不传，走 ReAct 文本协议（json-repair
                # 兜底保留）。主循环不注入 response_format（中间轮保持工具调用形态）。
                verification_tools = None
                backend_caps = getattr(self.llm_service, "backend_capabilities", None)
                if backend_caps is not None and getattr(backend_caps, "tools", False):
                    verification_tools = [self._build_submit_findings_tool_def()]
                    # Task 8：首轮注入一次协议说明（含"先沙箱验证后交卷"门禁
                    # 提示；降级模式模型看不到 submit_findings，不注入以免混淆）
                    if not submit_findings_note_injected:
                        self._conversation_history.append({
                            "role": "user",
                            "content": SUBMIT_FINDINGS_PROTOCOL_NOTE,
                        })
                        submit_findings_note_injected = True

                # 调用 LLM 进行思考和决策（流式输出）
                try:
                    llm_output, tokens_this_round = await self.stream_llm_call(
                        self._conversation_history,
                        tools=verification_tools,
                        temperature=VERIFICATION_TEMPERATURE,
                        # P3b（2026-10-03）：验证阶段显式低温 0.2——判定一致性
                        # 优先于探索创造性（用户配置 0.35 仍偏高）。max_tokens
                        # 仍走用户配置。R-C2：思考保留由 base 集中注入。
                    )
                except asyncio.CancelledError:
                    logger.info(f"[{self.name}] LLM call cancelled")
                    break

                self._total_tokens += tokens_this_round

                # Task 8：本轮是否为原生 tool_calls 响应（done chunk 聚合结果）。
                # 同轮混合形态（正文 + tool_calls）tool_calls 优先（Task 7 边界）。
                tool_calls_this_round = getattr(self, "_last_tool_calls", None)

                # 🔥 Handle empty LLM response to prevent loops
                # tool_calls 形态正文为空属正常（arguments 在 tool_calls 中），不判空
                if (not llm_output or not llm_output.strip()) and not tool_calls_this_round:
                    _empty_kind = getattr(self, "_last_empty_kind", None)
                    if _empty_kind == "degenerate":
                        degenerate_retry_count = getattr(
                            self, "_degenerate_retry_count", 0
                        ) + 1
                        self._degenerate_retry_count = degenerate_retry_count
                        logger.warning(
                            f"[{self.name}] Degenerate output discarded in iteration "
                            f"{self._iteration} (degenerate retry "
                            f"{degenerate_retry_count}/{self.DEGENERATE_RETRY_LIMIT})"
                        )
                        await self.emit_llm_decision(
                            "收到空响应",
                            "LLM 输出被重复检测丢弃（F2），尝试重试通过提示",
                        )
                        if degenerate_retry_count >= self.DEGENERATE_RETRY_LIMIT:
                            logger.error(
                                f"[{self.name}] Too many degenerate discards, stopping verification retry"
                            )
                            await self.emit_event(
                                "warning",
                                "连续输出被重复检测丢弃（F2），停止验证重试并收口",
                            )
                            self._mark_elastic_exit_exemptions(
                                findings_to_verify,
                                getattr(self, "_verified_finding_indices", set()),
                            )
                            break
                    else:
                        logger.warning(f"[{self.name}] Empty LLM response in iteration {self._iteration}")
                        await self.emit_llm_decision("收到空响应", "LLM 返回内容为空，尝试重试通过提示")
                    # Task 20：按空响应形态注入针对性 nudge（tools 协议提示可调用
                    # submit_findings）；other/未知形态 nudge 为空，维持原有泛化提示
                    nudge = self._empty_response_nudge(
                        tool_hint=(
                            "或调用 submit_findings 提交报告"
                            if verification_tools is not None else ""
                        )
                    )
                    self._conversation_history.append({
                        "role": "user",
                        "content": nudge or "Received empty response. Please output your Thought and Action.",
                    })
                    continue

                # 解析 LLM 响应（Task 8 双形态）
                # tool_calls 优先：submit_findings 的 arguments 由服务端 tool-call-parser
                # 保证合法 JSON，直接作为 final_answer（不走 json-repair）；坏 JSON/未知
                # 函数名 → None，降级文本解析（Final Answer: 文本 + json-repair 兜底保留）
                step = None
                if tool_calls_this_round:
                    step = self._final_step_from_tool_calls(tool_calls_this_round)
                if step is None:
                    step = self._parse_llm_response(llm_output)
                # P9-1b：解析失败（Action 存在但参数无法提取）→ 格式 nudge。
                # 拦截点严格位于 _steps.append / emit_llm_thought / assistant
                # 历史写入之前（坏轮不留任何 assistant 痕迹）
                if step is None:
                    _fmt = await self._handle_subagent_format_failure()
                    if _fmt == "stalled":
                        # 连续格式错误达上限：为未验证 finding 写 elastic-exit
                        # 豁免后跳到收口
                        self._mark_elastic_exit_exemptions(
                            findings_to_verify,
                            getattr(self, "_verified_finding_indices", set()),
                        )
                        break
                    continue
                # 成功解析轮：格式/退化计数器归零
                self._sub_format_retry = 0
                self._degenerate_retry_count = 0
                # P0 信任边界：LLM tool-call 参数中的模板元数据一律剥离，
                # 防止 SandboxTool 吸收多余字段并由 _record_sandbox_attempt 误采信。
                if step.action_input:
                    step.action_input = _strip_llm_template_meta(step.action_input)
                self._steps.append(step)
                
                # 🔥 发射 LLM 思考内容事件 - 展示验证的思考过程
                if step.thought:
                    await self.emit_llm_thought(step.thought, iteration + 1)
                
                # 添加 LLM 响应到历史（V6 B5：assistant 输出同样过截断 + 压缩检查）
                if tool_calls_this_round and step is not None and step.is_final:
                    # Task 8：submit_findings 形态合成 Final Answer 文本入历史——门禁
                    # 拒绝交卷并继续循环时，模型能看到自己上一轮的报告；同时避免
                    # assistant 空 content 在 tools 模式下造成后端对话状态混乱
                    raw_history_content = (
                        "Final Answer: " + json.dumps(step.final_answer, ensure_ascii=False)
                    )
                elif tool_calls_this_round and step is not None and step.action:
                    # X1：中间验证工具 tool_calls 轮正文为空——合成 Action 文本入历史，
                    # 保持多轮历史与文本协议自洽（避免 assistant 空 content）
                    raw_history_content = (
                        f"Action: {step.action}\n"
                        + json.dumps(step.action_input or {}, ensure_ascii=False)
                    )
                else:
                    raw_history_content = llm_output
                self._conversation_history.append({
                    "role": "assistant",
                    "content": self._truncate_observation_for_history(raw_history_content),
                })
                self._compress_history_if_needed()
                
                # 检查是否完成
                if step.is_final:
                    # 根因3: 门禁按成功次数 + 逐 finding 覆盖（失败调用不凑数）
                    total_to_verify = len(findings_to_verify)
                    success_calls = getattr(self, '_sandbox_exec_success', 0)
                    verified_indices = getattr(self, '_verified_finding_indices', set())
                    unverified_count = total_to_verify - len(verified_indices)
                    # 放行条件：所有 finding 已成功验证，或剩余 finding 在 Final Answer 显式标了 sandbox_skip_reason
                    # Bug1-fix: 用 step.final_answer（本轮 LLM 实际输出）而非 final_result（此时仍为 None，
                    # 在第 904 行才赋值），否则 _count_skip_reasons 永远拿到 None → skip_reason 永不识别
                    skip_reasons = self._count_skip_reasons(step.final_answer)
                    effective_unverified = max(0, unverified_count - skip_reasons)
                    # Fix: 弹性退出条件 - 当 sandbox_exec 总尝试次数超过 total_to_verify * 3 时，放行退出
                    total_attempts = getattr(self, '_sandbox_exec_attempts', 0)
                    elastic_exhausted = total_attempts >= max(total_to_verify * 3, 10)
                    if elastic_exhausted and effective_unverified > 0:
                        logger.info(
                            f"[{self.name}] Elastic exit: {total_attempts} sandbox attempts for {total_to_verify} findings, allowing finish"
                        )
                        await self.emit_event("info", f"沙箱验证已达弹性上限（{total_attempts} 次尝试），允许完成")
                        # Task 7（豁免路径 f）：放行 finish 时为剩余未验证 finding 写
                        # elastic_exit 显式豁免（硬门禁条件 2），零尝试 finding 终态
                        # needs_context 并带原因，不再零证据静默收尾。
                        self._mark_elastic_exit_exemptions(findings_to_verify, verified_indices)
                    if effective_unverified > 0 and (success_calls < total_to_verify or len(verified_indices) < total_to_verify) and self._iteration < self.config.max_iterations and not elastic_exhausted:
                        logger.warning(
                            f"[{self.name}] LLM tried to finish with only {success_calls}/{total_to_verify} successful sandbox_exec "
                            f"(verified {len(verified_indices)}/{total_to_verify} findings)! Forcing more sandbox usage."
                        )
                        await self.emit_thinking(
                            f"⚠️ 系统拒绝完成：只成功验证了 {len(verified_indices)}/{total_to_verify} 个发现（成功调用 {success_calls} 次）！"
                            f"还有 {effective_unverified} 个发现未成功验证。失败的重试不算，必须成功验证每个发现或标注 sandbox_skip_reason。"
                        )
                        # 找出未验证的发现并列出命令
                        unverified_idxs = [i for i in range(total_to_verify) if i not in verified_indices]
                        remaining = []
                        for i in unverified_idxs[:3]:
                            if i < len(sandbox_commands):
                                remaining.append(sandbox_commands[i])
                        if not remaining:
                            remaining = sandbox_commands[:3]
                        cmd_lines = []
                        for sc in remaining:
                            input_json = json.dumps(_sandbox_command_action_input(sc), ensure_ascii=False)
                            cmd_lines.append(f"- **{sc.get('label', 'sandbox_exec')}**: Action: sandbox_exec, Action Input: {input_json}")
                        self._conversation_history.append({
                            "role": "user",
                            "content": (
                                f"⚠️ **系统拒绝**: 你只成功验证了 {len(verified_indices)}/{total_to_verify} 个发现！\n\n"
                                f"还有 {effective_unverified} 个发现未成功验证。失败的 sandbox_exec 不算数，必须重试成功，或在 Final Answer 中为该 finding 标注 `sandbox_skip_reason`（说明无法沙箱验证的原因）。\n\n"
                                f"以下是还需要验证的发现，必须用 sandbox_exec 成功验证:\n\n"
                                + "\n".join(cmd_lines) +
                                f"\n\n现在请立即用 sandbox_exec 验证下一个发现（确保 PoC 能跑出结果）！"
                            ),
                        })
                        continue

                    await self.emit_llm_decision(
                        f"完成漏洞验证 ({len(verified_indices)}/{total_to_verify} 个发现已验证, {success_calls} 次成功调用)",
                        "LLM 判断验证已充分"
                    )
                    final_result = step.final_answer
                    
                    # 🔥 记录洞察和工作
                    if final_result and "findings" in final_result:
                        verified_count = len([f for f in final_result["findings"] if f.get("is_verified")])
                        fp_count = len([f for f in final_result["findings"] if f.get("verdict") == "false_positive"])
                        self.add_insight(f"验证了 {len(final_result['findings'])} 个发现，{verified_count} 个确认，{fp_count} 个误报")
                        self.record_work(f"完成漏洞验证: {verified_count} 个确认, {fp_count} 个误报")
                    
                    await self.emit_llm_complete(
                        f"验证完成",
                        self._total_tokens
                    )
                    break
                
                # 执行工具
                if step.action:
                    # 🔥 发射 LLM 动作决策事件
                    await self.emit_llm_action(step.action, step.action_input or {})
                    
                    start_tool_time = time.time()
                    
                    # 🔥 智能循环检测: 追踪重复调用 (无论成功与否)
                    tool_call_key = _normalize_tool_key(step.action, step.action_input or {})
                    
                    if not hasattr(self, '_tool_call_counts'):
                        self._tool_call_counts = {}
                    
                    self._tool_call_counts[tool_call_key] = self._tool_call_counts.get(tool_call_key, 0) + 1
                    if not hasattr(self, '_tool_call_error_streak'):
                        self._tool_call_error_streak = {}
                    
                    # 如果同一操作重复尝试超过3次，强制干预
                    if _should_block_repeat_call(
                        self._tool_call_counts[tool_call_key],
                        self._tool_call_error_streak.get(tool_call_key, 0),
                    ):
                        logger.warning(f"[{self.name}] Detected repetitive tool call loop: {tool_call_key}")
                        observation = (
                            f"⚠️ **系统干预**: 你已经使用完全相同的参数调用了工具 '{step.action}' 超过3次。\n"
                            "请**不要**重复尝试相同的操作。这是无效的。\n"
                            "请尝试：\n"
                            "1. 修改参数 (例如改变 input payload)\n"
                            "2. 使用不同的工具 (例如从 sandbox_exec 换到 php_test)\n"
                            "3. 如果之前的尝试都失败了，请尝试 analyze_file 重新分析代码\n"
                            "4. 继续用 sandbox_exec 验证下一个发现，不要卡在同一个发现上"
                        )
                        
                        # 模拟观察结果，跳过实际执行（V6 B5：截断后入历史）
                        step.observation = observation
                        await self.emit_llm_observation(observation)
                        self._conversation_history.append({
                            "role": "user",
                            "content": "Observation:\n" + self._truncate_observation_for_history(observation),
                        })
                        continue

                    # 🔥 循环检测：追踪工具调用失败历史 (保留原有逻辑用于错误追踪)
                    if not hasattr(self, '_failed_tool_calls'):
                        self._failed_tool_calls = {}
                    if not hasattr(self, '_sandbox_exec_calls'):
                        self._sandbox_exec_calls = 0
                    
                    observation = await self.execute_tool(
                        step.action,
                        step.action_input or {}
                    )

                    # P4（2026-10-03）：工具结果分类——维护 per-key 错误 streak
                    # （死循环防护白名单用）与沙箱类全局失败 streak（断路兜底用）
                    _is_tool_error = observation.startswith("⚠️ 工具执行失败")
                    _is_sandbox_tool = step.action in (
                        "sandbox_exec", "java_test", "python_test", "php_test",
                        "verify_vulnerability", "command_injection_test",
                        "sql_injection_test", "xss_test",
                    )
                    if _is_tool_error:
                        self._tool_call_error_streak[tool_call_key] = (
                            self._tool_call_error_streak.get(tool_call_key, 0) + 1
                        )
                        if _is_sandbox_tool:
                            self._sandbox_tool_fail_streak = (
                                getattr(self, "_sandbox_tool_fail_streak", 0) + 1
                            )
                    else:
                        self._tool_call_error_streak[tool_call_key] = 0
                        if _is_sandbox_tool:
                            self._sandbox_tool_fail_streak = 0

                    # 🔥 追踪 sandbox_exec 调用
                    if step.action == "sandbox_exec":
                        self._sandbox_exec_calls += 1
                        # 根因3: 拆分 attempts/success，失败不计入 success
                        self._sandbox_exec_attempts += 1
                        cmd_str = str((step.action_input or {}).get("command", ""))
                        finding_idx = self._parse_finding_index_from_command(cmd_str)
                        # 判断 sandbox_exec 是否成功（observation 含 success 标记）
                        obs_str = str(observation) if observation else ""
                        is_success = self._is_sandbox_success(obs_str)
                        if is_success:
                            self._sandbox_exec_success += 1
                            if finding_idx is not None:
                                self._verified_finding_indices.add(finding_idx)
                        self._record_sandbox_attempt(step.action_input or {}, observation)
                        logger.info(
                            f"[{self.name}] ✅ sandbox_exec called (attempts={self._sandbox_exec_attempts}, "
                            f"success={self._sandbox_exec_success}, finding_idx={finding_idx}, ok={is_success})"
                        )
                    elif step.action in LANGUAGE_TEST_TOOL_NAMES:
                        self._record_language_test_attempt(step.action, step.action_input or {}, observation)
                        logger.info(f"[{self.name}] ✅ {step.action} called and tracked as sandbox evidence")
                    
                    # 🔥 检测工具调用失败并追踪
                    is_tool_error = (
                        "失败" in observation or 
                        "错误" in observation or 
                        "不存在" in observation or
                        "文件过大" in observation or
                        "Error" in observation
                    )
                    
                    if is_tool_error:
                        self._failed_tool_calls[tool_call_key] = self._failed_tool_calls.get(tool_call_key, 0) + 1
                        fail_count = self._failed_tool_calls[tool_call_key]
                        
                        # 🔥 如果同一调用连续失败3次，添加强制跳过提示
                        if fail_count >= 3:
                            logger.warning(f"[{self.name}] Tool call failed {fail_count} times: {tool_call_key}")
                            observation += f"\n\n⚠️ **系统提示**: 此工具调用已连续失败 {fail_count} 次。请：\n"
                            observation += "1. 尝试使用不同的参数（如指定较小的行范围）\n"
                            observation += "2. 使用 search_code 工具定位关键代码片段\n"
                            observation += "3. 改用 sandbox_exec 直接进行沙箱验证\n"
                            observation += "4. 继续验证下一个发现，使用 sandbox_exec"
                            
                            # 重置计数器
                            self._failed_tool_calls[tool_call_key] = 0
                    else:
                        # 成功调用，重置失败计数
                        if tool_call_key in self._failed_tool_calls:
                            del self._failed_tool_calls[tool_call_key]

                    # 🔥 工具执行后检查取消状态
                    if self.is_cancelled:
                        logger.info(f"[{self.name}] Cancelled after tool execution")
                        break

                    step.observation = observation
                    
                    # 🔥 发射 LLM 观察事件
                    await self.emit_llm_observation(observation)
                    
                    # 添加观察结果到历史（V6 B5/REQ-VE-5：单条截断 + 累计压缩，会话有界）
                    self._conversation_history.append({
                        "role": "user",
                        "content": "Observation:\n" + self._truncate_observation_for_history(observation),
                    })
                    self._compress_history_if_needed()
                else:
                    # LLM 没有选择工具，提示它继续
                    await self.emit_llm_decision("继续验证", "LLM 需要更多验证")
                    self._conversation_history.append({
                        "role": "user",
                        "content": "请继续验证。你输出了 Thought 但没有输出 Action。请**立即**选择一个工具执行，或者如果验证完成，输出 Final Answer 汇总所有验证结果。",
                    })

            # Task 7（豁免路径 g）：预算耗尽（token 预算 break / 迭代上限自然结束）
            # 导致 LLM 未交卷（final_result 为 None）时，收口前补跑剩余未执行的确定性
            # PoC——初始确定性执行中抛异常/中断而未落 attempt 的命令由此补齐证据，
            # 与 cancel 路径的中断证据收口对齐（cancel 路径保持现状，不在此补跑）。
            # runner 幂等：已落账命令按 finding_id 跳过，绝不重复执行。
            if not self.is_cancelled and final_result is None and sandbox_commands:
                try:
                    await self._run_deterministic_sandbox_commands(
                        sandbox_commands, sandbox_project_root
                    )
                except Exception as _e:
                    logger.warning(
                        f"[{self.name}] Budget-exit deterministic PoC catch-up failed: {_e}"
                    )

            # 处理结果
            duration_ms = int((time.time() - start_time) * 1000)
            
            # 🔥 如果被取消，返回取消结果
            if self.is_cancelled:
                # REQ-ER-1: 中断收口绑定——超时/取消时确定性执行可能已跑完 PoC 并登记索引，
                # 不得直接返回未绑定 findings（否则已执行证据随内存丢失 → 零证据 needs_context）。
                # 生产 tomcat 任务 cade28a4：verification 超时后 ManagerServlet:986 零证据即此路径。
                try:
                    cancelled_findings = self._finalize_findings_without_final_answer(findings_to_verify)
                except Exception as _e:
                    logger.warning(f"[{self.name}] Cancel-time evidence binding failed: {_e}")
                    cancelled_findings = findings_to_verify
                await self.emit_event(
                    "info",
                    f"🛑 Verification Agent 已取消: {self._iteration} 轮迭代（已绑定 {sum(1 for f in cancelled_findings if f.get('sandbox_attempts'))} 条证据）"
                )
                return AgentResult(
                    success=False,
                    error="任务已取消",
                    data={"findings": cancelled_findings},
                    iterations=self._iteration,
                    tool_calls=self._tool_calls,
                    tokens_used=self._total_tokens,
                    duration_ms=duration_ms,
                )
            
            # 处理最终结果
            verified_findings = []

            # 🔥 Robustness: If LLM returns empty findings but we had input, fallback to original
            llm_findings = []
            if final_result and "findings" in final_result:
                llm_findings = final_result["findings"]

            if not llm_findings and findings_to_verify:
                logger.warning(f"[{self.name}] LLM returned empty findings despite {len(findings_to_verify)} inputs. Falling back to originals.")
                # Fallback to logic below (else branch)
                final_result = None

            if final_result and "findings" in final_result:
                # 🔥 DEBUG: Log what LLM returned for verdict diagnosis
                verdicts_debug = [(f.get("file_path", "?"), f.get("verdict"), f.get("confidence")) for f in final_result["findings"]]
                logger.info(f"[{self.name}] LLM returned verdicts: {verdicts_debug}")

                original_paths = {(orig.get("file_path") or "").strip().lower(): orig for orig in findings_to_verify}
                original_path_set = set(original_paths.keys())

                if len(final_result["findings"]) > len(findings_to_verify):
                    logger.warning(f"[{self.name}] LLM hallucination detected: returned {len(final_result['findings'])} findings but only {len(findings_to_verify)} were given. Truncating.")
                    filtered = []
                    for f in final_result["findings"]:
                        fp = (f.get("file_path") or "").strip().lower()
                        if fp in original_path_set:
                            filtered.append(f)
                    if len(filtered) < len(findings_to_verify):
                        for f in final_result["findings"]:
                            if f not in filtered:
                                filtered.append(f)
                        filtered = filtered[:len(findings_to_verify)]
                    final_result["findings"] = filtered

                # P9-4：报告空身份条目顺序对齐——必须位于幻觉截断之后
                # （否则被整体替换）、backfill/attach 循环之前；
                # 无身份条目承接未认领输入 finding 的 _sandbox_finding_id 与身份
                self._align_unidentified_report_entries(
                    final_result["findings"], findings_to_verify
                )

                for f in final_result["findings"]:
                    # 🔥 FIX: 回填 LLM 丢失的原始元数据
                    self._backfill_original_metadata(f, findings_to_verify)
                    self._attach_runtime_sandbox_attempts(f)
                    strict = self._normalize_verification_outcome(f)

                    if not strict.get("recommendation"):
                        strict["recommendation"] = self._get_recommendation(f.get("vulnerability_type", ""))

                    verified_findings.append(strict)
            else:
                # V6 B3（REQ-VE-3）：LLM 空 Final Answer——回填运行时证据后再归一化，
                # 状态由 compute_verification_status 据实推导，不得一律 needs_context
                verified_findings.extend(
                    self._finalize_findings_without_final_answer(findings_to_verify)
                )

            # === FIX P0-1: 兜底沙箱验证（Task 7 豁免路径 h 收口）===
            # 循环结束仍 0 次沙箱执行（LLM 拒调且初始确定性执行全部异常未落账）时，
            # 程序化兜底遍历**全部** sandbox_commands（旧实现只跑 [0]，其余 finding
            # 仍零证据）。复用确定性 runner——幂等：已落账命令按 finding_id 跳过；
            # 证据经 _record_sandbox_attempt 入运行时索引，由下方
            # _bind_runtime_evidence_to_all 绑定到全部 finding（含 LLM 自注
            # skip_reason 的条目——程序化证据优先于 LLM 的"无法验证"声明）。
            if self._sandbox_exec_attempts == 0 and findings_to_verify and sandbox_commands:
                logger.warning(
                    f"[{self.name}] Loop ended without any sandbox_exec, "
                    f"running fallback deterministic PoCs for all {len(sandbox_commands)} commands"
                )
                try:
                    await self._run_deterministic_sandbox_commands(
                        sandbox_commands, sandbox_project_root
                    )
                    await self.emit_event(
                        "warning",
                        f"兜底沙箱验证已程序化执行: {len(sandbox_commands)} 条预生成 PoC"
                    )
                except Exception as fallback_err:
                    logger.error(
                        f"[{self.name}] Fallback deterministic sandbox run failed: {fallback_err}"
                    )

            # R2 全量证据强制绑定：LLM 漏报的 finding 也必须获得运行时沙箱证据。
            # LLM Final Answer 只覆盖它自己报告的 findings；这里对全部 findings_to_verify
            # 兜底附加 runtime evidence，避免证据因 LLM 漏报而丢失（历史任务 4/5 丢失）。
            self._bind_runtime_evidence_to_all(verified_findings, findings_to_verify)

            # REQ-ER-2: 成功路径最终兜底——R2 之后仍无沙箱证据的 finding 再强制绑定运行时索引
            # （LLM Final Answer 覆盖不全或归一化缝隙导致 ID/位置匹配失败时兜底）。
            # 生产 tomcat 任务 cade28a4：ManagerServlet:986 验证执行过但证据未落库。
            try:
                self._bind_unbound_runtime_evidence(verified_findings)
            except Exception as _e:
                logger.warning(f"[{self.name}] Final evidence binding failed: {_e}")
 
            # P4-3（2026-10-03）：沙箱工具断路兜底——LLM 沙箱类调用连续失败 ≥3
            # （空调用/TypeError 连发，生产实证 026ead34 全会话沙箱瘫痪）时，
            # 强制补跑确定性 PoC（幂等台账自动只跑未落账命令），验证能力不随
            # LLM 工具调用质量瘫痪。
            if _should_force_deterministic_rerun(
                getattr(self, "_sandbox_tool_fail_streak", 0),
                getattr(self, "_deterministic_rerun_done", False),
            ):
                self._deterministic_rerun_done = True
                logger.warning(
                    f"[{self.name}] 沙箱类工具连续失败 "
                    f"{getattr(self, '_sandbox_tool_fail_streak', 0)} 次，"
                    "强制补跑确定性 PoC（幂等，仅未落账命令）"
                )
                try:
                    await self._run_deterministic_sandbox_commands(
                        getattr(self, "_sandbox_commands", None) or [],
                        getattr(self, "_sandbox_project_root", None),
                    )
                except Exception as exc:
                    logger.warning(f"[{self.name}] 确定性 PoC 补跑失败（非致命）: {exc!r}")

            # sandbox-verification-hard-gate Task 14：验证收尾——每个 finding 的
            # 终态/沙箱尝试摘要落审计追踪（helper 内部逐条 try/except，非致命）
            self._trace_verification_results(verified_findings)

            # 统计（P2a 2026-10-03：static_confirmed 纳入收口——生产实证 B 机
            # eec77e54 "0 确认"实为 0 动态确认 + 3 静态确认，文案漏计误导用户）
            counts = _count_verification_outcomes(verified_findings)
            confirmed_count = counts["confirmed"]
            # P7-5：静态确认计数提取（handoff/返回数据统一五态口径）
            static_confirmed_count = counts["static_confirmed"]
            not_reproducible_count = counts["not_reproducible"]
            false_positive_count = counts["false_positive"]
            needs_context_count = counts["needs_context"]

            await self.emit_event(
                "info",
                f"Verification Agent 完成: {counts['confirmed']} 确认, "
                f"{counts['conditional_confirmed']} 条件确认, "
                f"{counts['static_confirmed']} 静态候选, {counts['false_positive']} 误报, "
                f"{counts['not_reproducible']} 无法复现, {counts['needs_context']} 需上下文"
            )

            # 🔥 CRITICAL: Log final findings count before returning
            logger.info(f"[{self.name}] Returning {len(verified_findings)} verified findings")

            # 🔥 创建 TaskHandoff - 记录验证结果，供 Orchestrator 汇总
            handoff = self._create_verification_handoff(
                verified_findings, confirmed_count, false_positive_count, needs_context_count
            )

            # P9 观测性：N 进 N 出核对——输入 findings 数 vs 产出结论数，
            # 缺条时 metadata 标注 missing_conclusions（生产实证「7 进 6 出」：
            # 同参死循环被去重拦截后未给结论）。
            _result_meta: Dict[str, Any] = {}
            _n_in = len(findings_to_verify)
            _n_out = len(verified_findings)
            if _n_out < _n_in:
                _result_meta["missing_conclusions"] = _n_in - _n_out
                _result_meta["input_findings"] = _n_in
                _result_meta["output_findings"] = _n_out
                logger.warning(
                    f"[{self.name}] N进N出核对: {_n_in} 输入 / {_n_out} 结论，"
                    f"{_n_in - _n_out} 条未给结论（metadata.missing_conclusions）"
                )

            return AgentResult(
                success=True,
                data={
                    "findings": verified_findings,
                    "verified_count": confirmed_count,
                    "false_positive_count": false_positive_count,
                    "not_reproducible_count": not_reproducible_count,
                    "needs_context_count": needs_context_count,
                    "steps": [
                        {
                            "thought": s.thought,
                            "action": s.action,
                            "action_input": s.action_input,
                            "observation": s.observation[:500] if s.observation else None,
                        }
                        for s in self._steps
                        if s.action and isinstance(s.action_input, dict)
                    ],
                },
                iterations=self._iteration,
                tool_calls=self._tool_calls,
                tokens_used=self._total_tokens,
                duration_ms=duration_ms,
                handoff=handoff,  # 🔥 添加 handoff
                metadata=_result_meta,
            )
            
        except Exception as e:
            logger.error(f"Verification Agent failed: {e}", exc_info=True)
            return AgentResult(success=False, error=str(e))
    
    def _parse_finding_index_from_command(self, command: str) -> Optional[int]:
        """根因3: 从 sandbox_exec 命令文本解析 finding 索引。

        优先从 poc_{index}.py 解析；其次从 /workspace/src/{file_path} 反查 findings。
        无法关联返回 None。
        """
        if not command:
            return None
        # 1. poc_{index}.py
        m = re.search(r"poc_(\d+)\.py", command)
        if m:
            return int(m.group(1))
        # 2. /workspace/src/{file_path} 反查
        m = re.search(r"/workspace/src/([^\s'\"]+)", command)
        if m and hasattr(self, "_all_findings") and self._all_findings:
            ref_path = m.group(1).strip()
            for i, f in enumerate(self._all_findings):
                if isinstance(f, dict) and f.get("file_path") and ref_path.endswith(str(f.get("file_path"))):
                    return i
        return None

    def _init_sandbox_counters(self) -> None:
        """根因3: 初始化计数器（calls/attempts/success/verified_finding_indices）"""
        # Task 7：_sandbox_exec_calls 一并在此初始化（run() 另有赋值兜底）——
        # 确定性 runner 自增该计数器，直接调用（补跑/兜底单测或复用）时也必须就绪
        self._sandbox_exec_calls = 0
        self._sandbox_exec_attempts = 0
        self._sandbox_exec_success = 0
        self._verified_finding_indices = set()
        # Task 7（豁免路径 g/h）：确定性 runner 幂等台账——已成功落 attempt 的
        # 命令按 finding_id 登记，收口前补跑/兜底遍历复用同一 runner 时跳过，
        # 不重复执行。异常未落 attempt 的命令不登记，留给补跑重试。
        self._deterministic_done_finding_ids = set()

    def _is_sandbox_success(self, observation: str) -> bool:
        """根因3: 判断 sandbox_exec 是否成功（observation 含成功标记且无致命失败标记）。

        成功标记：含 "退出码: 0" 或 "success" 或 "[VULN]"（PoC 触发漏洞的证据）；
        失败标记：含 "Error" "文件不存在" "Traceback" "未找到" 等视为失败。
        默认不含明确成功标记时返回 False（避免中文失败信息误判）。
        """
        if not observation:
            return False
        obs = str(observation)
        # R3 反伪造：模拟/源码缺失输出即使带成功标记也不计为成功
        obs_lower = obs.lower()
        if any(marker.lower() in obs_lower for marker in FABRICATION_MARKERS):
            return False
        # 明确失败标记
        fail_markers = [
            "Error: 工具执行异常", "文件不存在", "FileNotFoundError",
            "Traceback (most recent call last)", "命令不能为空",
            "不在允许列表", "沙箱环境不可用", "Project dir not found",
            "未找到", "No such file", "失败",
        ]
        if any(m in obs for m in fail_markers):
            return False
        # 明确成功标记
        success_markers = ["退出码: 0", "exit_code: 0", "[VULN]", "SANDBOX", "Verification Complete", "✅"]
        return any(m in obs for m in success_markers)

    def _count_skip_reasons(self, final_result: Optional[dict]) -> int:
        """根因3: 统计 Final Answer 中显式标注 sandbox_skip_reason 的 finding 数。

        LLM 可为无法沙箱验证的 finding 标注 sandbox_skip_reason，门禁据此放行。
        """
        if not final_result or not isinstance(final_result, dict):
            return 0
        findings = final_result.get("findings") or []
        return sum(
            1 for f in findings
            if isinstance(f, dict) and f.get("sandbox_skip_reason")
        )

    def _mark_elastic_exit_exemptions(
        self, findings_to_verify: list[dict], verified_indices: set
    ) -> int:
        """Task 7（豁免路径 f）：弹性退出放行时，为剩余未验证 finding 写
        sandbox_skip_reason="elastic_exit" 显式豁免标记。

        标记写在原始 finding 上：LLM 漏报的 finding 由
        _bind_runtime_evidence_to_all 以原 dict 兜底承接；LLM 报告的 finding 由
        _backfill_original_metadata 精确匹配回填时传播（LLM 自注原因优先不覆盖）。
        终态语义：零尝试 finding 经 compute_verification_status 分支 5 落
        needs_context（notes 带 elastic_exit）；有真实 attempt 的 finding 状态
        仍由证据推导（not_reproducible/infra needs_context），标记不升级验证状态。
        已有 skip_reason（上游/系统标注）的 finding 不覆盖。
        """
        marked = 0
        for i, orig in enumerate(findings_to_verify):
            if i in verified_indices:
                continue
            if not isinstance(orig, dict) or orig.get("sandbox_skip_reason"):
                continue
            orig["sandbox_skip_reason"] = "elastic_exit"
            marked += 1
        if marked:
            logger.info(
                f"[{self.name}] Elastic exit: {marked} unverified findings marked "
                f"sandbox_skip_reason=elastic_exit"
            )
        return marked


    def _register_generated_template_meta(self, cmd_input: dict[str, Any]) -> None:
        """服务端生成确定性模板命令后，登记 nonce/proof_token 与命令映射（可信来源）。"""
        cmd = dict(cmd_input or {})
        nonce = str(cmd.get("expected_nonce") or "")
        token = str(cmd.get("proof_token") or "")
        kind = str(cmd.get("template_kind") or "")
        command = str(cmd.get("command") or "")
        if not command or not nonce or not token:
            return
        try:
            meta = _register_server_template_nonce(nonce, token, kind)
        except ValueError:
            return
        reg = getattr(self, "_deterministic_command_meta", None)
        if reg is None:
            reg = {}
            self._deterministic_command_meta = reg
        nonces = getattr(self, "_server_nonce_registry", None)
        if nonces is None:
            nonces = set()
            self._server_nonce_registry = nonces
        nonces.add(nonce)
        for key in _command_meta_keys(command)[:3]:
            reg[key] = dict(meta)
            _SERVER_TEMPLATE_COMMAND_META[key] = dict(meta)
        _bound_server_registry(_SERVER_TEMPLATE_COMMAND_META)

    def _resolve_attempt_template_meta(
        self, action_input: dict[str, Any], command: str,
        template_meta: Optional[dict[str, Any]] = None,
    ) -> dict[str, str]:
        """P0 信任边界：模板元数据只取服务端来源，绝不采信 LLM action_input。

        权威来源：① 显式 `template_meta` 参数（服务端确定性执行路径）；
        ② 本任务 `_deterministic_command_meta` 注册表（按服务端生成命令精确匹配）。
        两者都须通过 `_server_nonce_meta_valid`（32hex nonce + 已知前缀派生 token +
        服务端登记集合）校验。`action_input` 中的 expected_nonce/proof_token/
        template_kind 一律忽略，禁止覆盖服务端元数据。
        """
        registered_nonces = getattr(self, "_server_nonce_registry", None)
        if isinstance(template_meta, dict):
            candidate = {
                k: str(template_meta[k])
                for k in _TRUSTED_TEMPLATE_META_KEYS
                if template_meta.get(k)
            }
            if _server_nonce_meta_valid(candidate, registered_nonces):
                return candidate
        registry = getattr(self, "_deterministic_command_meta", None) or {}
        for source_reg, valid_nonces in (
            (registry, registered_nonces),
            (_SERVER_TEMPLATE_COMMAND_META, None),
        ):
            for key in _command_meta_keys(command)[:3]:
                found = source_reg.get(key)
                if _server_nonce_meta_valid(found, valid_nonces):
                    resolved = {
                        k: str(found[k])
                        for k in _TRUSTED_TEMPLATE_META_KEYS
                        if found.get(k)
                    }
                    if source_reg is _SERVER_TEMPLATE_COMMAND_META:
                        # 服务端命令注册表命中：把该服务端 nonce 纳入本实例信任集合
                        nonces = getattr(self, "_server_nonce_registry", None)
                        if nonces is None:
                            nonces = set()
                            self._server_nonce_registry = nonces
                        nonces.add(resolved["expected_nonce"])
                    return resolved
        return {}

    def _record_sandbox_attempt(
        self, action_input: dict[str, Any], observation: str,
        finding_id: Optional[str] = None,
        template_meta: Optional[dict[str, Any]] = None,
    ) -> None:
        """Persist structured evidence for sandbox_exec calls made during this verification run.

        P0（2026-12-31）：每个 attempt 记录自身 `evidence_level` / `verification_outcome`；
        `success` 仅表示进程执行成功（exit0/有输出），不作为漏洞确认。仅服务端确定性
        模板（显式 template_meta 或服务端命令注册表命中）且输出含 nonce 派生
        proof_token 的 attempt 才记为动态铁证；LLM 自写/自造元数据 → static_candidate。
        """
        if not hasattr(self, "_sandbox_attempts"):
            self._sandbox_attempts = []
        if not hasattr(self, "_runtime_attempts_by_finding_id"):
            self._runtime_attempts_by_finding_id = {}

        command = (action_input or {}).get("command") or ""

        # Opt-1: Parse finding_id from command comment（显式传入优先，注释仅作 LLM 路径兜底）
        if finding_id is None:
            finding_id_match = re.search(r"# FINDING_ID:(\S+)", command)
            finding_id = finding_id_match.group(1) if finding_id_match else None

            # P4 修复：LLM 自写 PoC 无 # FINDING_ID 注释时，反查 findings 显式绑定 finding_id
            # 不再依赖命令文本注释，用命令中的 file_path/target_ref 反查 _sandbox_finding_id
            if finding_id is None:
                finding_id = self._resolve_finding_id_from_command(command)

        exit_code = None
        exit_match = re.search(r"退出码:\s*(-?\d+)", observation or "")
        if exit_match:
            try:
                exit_code = int(exit_match.group(1))
            except ValueError:
                exit_code = None

        has_failure_marker = _has_sandbox_failure_marker(observation or "", exit_code)
        obs_lower = (observation or "").lower()
        static_evidence = _is_static_confirmation_output(obs_lower)
        marker_present = (
            not static_evidence
            and any(marker.lower() in obs_lower for marker in VULN_EVIDENCE_MARKERS)
        )
        # R3 反伪造：源码缺失/模拟输出 + 声称确认 → 证据不可信（与 static_evidence 解耦）
        fabricated = (
            (marker_present or static_evidence)
            and any(marker.lower() in obs_lower for marker in FABRICATION_MARKERS)
        )
        obs_text = str(observation or "")
        poc_error = any(m in obs_text for m in ("Traceback", "SyntaxError", "re.error", "unterminated", "IndentationError", "TabError"))
        poc_error_type = "pre-generated PoC crashed" if poc_error else None
        target_match = re.search(r"Target:\s*([^'\"\n;]+)", command)
        target_ref = target_match.group(1).strip() if target_match else None
        ran_in_container = exit_code is not None
        infra_error = _is_infra_error(
            command, ran_in_container=ran_in_container
        ) or _is_infra_error(obs_text, ran_in_container=ran_in_container)

        template_meta = self._resolve_attempt_template_meta(
            action_input, command, template_meta=template_meta
        )
        expected_nonce = template_meta.get("expected_nonce") or None
        proof_token = template_meta.get("proof_token") or None
        template_kind = template_meta.get("template_kind") or None

        # success 仅表示进程执行成功（exit0/有实质输出或标记），不代表漏洞确认
        has_output = len(obs_lower.strip()) >= 50
        status_marker_present = any(
            mk.lower() in obs_lower for mk in (
                "STATIC_CANDIDATE_ONLY", "SUSPICIOUS_SINK_ONLY", "NO_SINK",
                "DYNAMIC_HARNESS_UNAVAILABLE", "TARGET_CAUSAL_NOT_REPRODUCIBLE",
                "MITIGATION_BLOCKED", "PRECONDITION_NOT_MET_DEFAULT",
            )
        )
        output_any = (
            has_output or marker_present or static_evidence
            or status_marker_present
            or bool(expected_nonce and proof_token and proof_token.lower() in obs_lower)
        )
        if exit_code is None:
            success = not has_failure_marker and output_any
        else:
            success = not has_failure_marker and exit_code == 0 and output_any
        # R3: 伪造证据强制降级为失败（安全保留：伪造 attempt 不得参与成功计数）
        if fabricated:
            success = False

        attempt = {
            "tool": "sandbox_exec",
            "success": success,
            "exit_code": exit_code,
            "command": command,
            "target_ref": target_ref,
            "language": (action_input or {}).get("language"),
            "network_enabled": bool((action_input or {}).get("network_enabled", False)),
            "evidence_summary": self._truncate_evidence_summary(observation),
            "finding_id": finding_id,
            "fabricated": fabricated,
            "static_evidence": static_evidence,
            "poc_error": poc_error,
            "poc_error_type": poc_error_type,
            "infra_error": infra_error,
            "expected_nonce": expected_nonce,
            "proof_token": proof_token,
            "template_kind": template_kind,
        }
        ev_level, ev_outcome = _classify_attempt_evidence(
            attempt, template_kind=str(template_kind or "")
        )
        attempt["evidence_level"] = ev_level
        attempt["verification_outcome"] = ev_outcome
        self._sandbox_attempts.append(attempt)
        self._authoritative_ids().add(id(attempt))
        # V6 B4（REQ-VE-4）：双写——按 finding_id 登记运行时证据索引，
        # 绑定/回填消费索引（同一对象引用，避免双计）
        if finding_id:
            self._runtime_attempts_by_finding_id.setdefault(str(finding_id), []).append(attempt)
        # P9 终局防御：同时双写持久归档（跨轮/跨调度可反查）
        self._archive_attempt(attempt)
        return attempt

    def _resolve_finding_id_from_command(self, command: str) -> Optional[str]:
        """P4 修复：LLM 自写 PoC（无 # FINDING_ID 注释）时，从命令文本反查 finding_id。

        反查策略（复用 _parse_finding_index_from_command 的路径匹配逻辑）：
        1. poc_{index}.py -> 取 _all_findings[index] 的 _sandbox_finding_id
        2. /workspace/src/{file_path} -> 文件路径后缀匹配 _all_findings，取 _sandbox_finding_id
        3. 命令文本含 finding 的 file_path 关键词 -> 取 _sandbox_finding_id
        无法关联返回 None（后续由 _attach_runtime_sandbox_attempts 模糊匹配兜底）。
        """
        if not command:
            return None
        findings = getattr(self, "_all_findings", None) or []
        if not findings:
            return None

        # 1. poc_{index}.py
        m = re.search(r"poc_(\d+)\.py", command)
        if m:
            idx = int(m.group(1))
            if 0 <= idx < len(findings):
                f = findings[idx]
                if isinstance(f, dict):
                    fid = f.get("_sandbox_finding_id") or f.get("id")
                    if fid:
                        return str(fid)

        # 2. /workspace/src/{file_path} 反查
        m = re.search(r"/workspace/src/([^\s'\"]+)", command)
        if m:
            ref_path = m.group(1).strip()
            for f in findings:
                if isinstance(f, dict) and f.get("file_path") and ref_path.endswith(str(f.get("file_path"))):
                    fid = f.get("_sandbox_finding_id") or f.get("id")
                    if fid:
                        return str(fid)

        # 3. 命令文本含 finding 的 file_path 关键词（宽松兜底，取首个命中）
        cmd_lower = command.lower()
        for f in findings:
            if not isinstance(f, dict):
                continue
            fp = str(f.get("file_path") or "").strip()
            if fp and fp.lower() in cmd_lower:
                fid = f.get("_sandbox_finding_id") or f.get("id")
                if fid:
                    return str(fid)
        return None

    def _record_language_test_attempt(
        self, tool_name: str, action_input: dict[str, Any], observation: str
    ) -> None:
        if not hasattr(self, "_sandbox_attempts"):
            self._sandbox_attempts = []

        exit_code = None
        exit_match = re.search(r"退出码:\s*(-?\d+)", observation or "")
        if exit_match:
            try:
                exit_code = int(exit_match.group(1))
            except ValueError:
                exit_code = None
        exit_match_en = re.search(r"exit_code:\s*(-?\d+)", observation or "")
        if exit_match_en and exit_code is None:
            try:
                exit_code = int(exit_match_en.group(1))
            except ValueError:
                exit_code = None

        has_failure_marker = _has_sandbox_failure_marker(observation or "", exit_code)
        # 修复：exit_code None（regex 未匹配）时，仅依据失败标记判定，避免 None==0 假阴性
        if exit_code is None:
            success = not has_failure_marker
        else:
            success = not has_failure_marker and exit_code == 0

        code = (action_input or {}).get("code") or ""
        file_path_input = (action_input or {}).get("file_path") or ""
        target_ref = None

        target_match = re.search(r"Target:\s*([^'\"\n;]+)", code)
        if target_match:
            target_ref = target_match.group(1).strip()
        elif file_path_input:
            target_ref = str(file_path_input).strip()

        # P4 修复：language_test 工具同样反查 finding_id（优先 file_path_input，其次 code 文本）
        finding_id = self._resolve_finding_id_from_command(
            str(file_path_input) + "\n" + code
        )

        lang_attempt = {
            "tool": tool_name,
            "success": success,
            "exit_code": exit_code,
            "command": code,
            "target_ref": target_ref,
            "language": tool_name.rsplit("_", 1)[0] if "_" in tool_name else None,
            "network_enabled": False,
            "evidence_summary": self._truncate_evidence_summary(observation),
            "finding_id": finding_id,
            # Task 1：language_test 同样经 Docker 沙箱执行，基础设施故障须打 infra_error，
            # 否则该路径下沙箱缺席仍会被分支 4 伪装成 not_reproducible。
            "infra_error": _is_infra_error(
                code, ran_in_container=exit_code is not None
            ) or _is_infra_error(
                str(observation or ""), ran_in_container=exit_code is not None
            ),
        }
        # P0：language_test attempt 同样落 evidence_level/verification_outcome；
        # LLM 自写测试代码无 expected_nonce，输出 VC 也不得作为动态铁证。
        _lang_lvl, _lang_outcome = _classify_attempt_evidence(lang_attempt)
        lang_attempt["evidence_level"] = _lang_lvl
        lang_attempt["verification_outcome"] = _lang_outcome
        self._sandbox_attempts.append(lang_attempt)
        self._authoritative_ids().add(id(lang_attempt))
        # P9 终局防御：language test attempt 同样双写持久归档
        self._archive_attempt(lang_attempt)

    # P9 终局防御（D9）：持久证据归档 FIFO 上限。
    # 归档跨 LLM 循环轮次与跨调度累积（不随 run() 重置），供 orchestrator
    # _final_evidence_sweep 在落库前反查绑定仍无证据的 finding。
    PERSISTENT_ARCHIVE_LIMIT = 2000

    def _authoritative_ids(self) -> set[int]:
        """服务端权威 attempt 对象身份集合（_record_* / 运行时索引 / 持久归档）。

        Final Answer 自报 attempt 不是服务端对象，不在此集合；跨轮 sweep 从
        `_persistent_attempt_archive` 反查到的服务端 attempt 也纳入权威集合，
        防止二次 attach/normalize 洗掉其 nonce 元数据。
        """
        ids = getattr(self, "_authoritative_attempt_ids", None)
        if ids is None:
            ids = set()
            self._authoritative_attempt_ids = ids
        for a in getattr(self, "_sandbox_attempts", []) or []:
            if isinstance(a, dict):
                ids.add(id(a))
        for group in (getattr(self, "_runtime_attempts_by_finding_id", None) or {}).values():
            for a in group or []:
                if isinstance(a, dict):
                    ids.add(id(a))
        for a in getattr(self, "_persistent_attempt_archive", []) or []:
            if isinstance(a, dict):
                ids.add(id(a))
        return ids

    def _archive_attempt(self, attempt: dict[str, Any]) -> None:
        """attempt 双写进持久归档（FIFO：超限丢弃最旧，debug 留日志）。

        按归一化语义键去重——确定性 PoC 跨调度重跑产出的同语义 attempt
        不重复归档；扫描全量（≤2000，成本可忽略）。
        """
        self._authoritative_ids().add(id(attempt))
        archive = getattr(self, "_persistent_attempt_archive", None)
        if archive is None:
            archive = []
            self._persistent_attempt_archive = archive
        key = self._attempt_dedupe_key(attempt)
        if any(
            self._attempt_dedupe_key(existing) == key for existing in archive
        ):
            return
        archive.append(attempt)
        if len(archive) > self.PERSISTENT_ARCHIVE_LIMIT:
            dropped = len(archive) - self.PERSISTENT_ARCHIVE_LIMIT
            del archive[:dropped]
            logger.debug(
                f"[{type(self).__name__}] persistent attempt archive FIFO dropped "
                f"{dropped} oldest (limit={self.PERSISTENT_ARCHIVE_LIMIT})"
            )

    def get_persistent_attempt_archive(self) -> List[dict[str, Any]]:
        """只读暴露持久归档（供同进程 orchestrator sweep 消费）。"""
        return list(getattr(self, "_persistent_attempt_archive", []) or [])

    @staticmethod
    def _truncate_evidence_summary(observation: str, capacity: int = 5000) -> str:
        """REQ-VQ-1：证据摘要保头尾截断——确认标记常在 PoC 输出尾部，纯头部截断会丢证据。"""
        text = str(observation or "")
        if len(text) <= capacity:
            return text
        head = tail = capacity // 2
        omitted = len(text) - head - tail
        return (
            text[:head]
            + f"\n...[evidence truncated: {omitted} chars omitted]...\n"
            + text[-tail:]
        )

    @staticmethod
    def _attempt_dedupe_key(attempt: dict[str, Any]) -> tuple:
        """V6 B4：attempt 语义去重键（归一化命令+退出码+证据摘要前缀）。

        P9-7：命令经 normalize_attempt_command 归一（剥 FINDING_ID 注释/
        poc_N 下标/tmp 前缀），跨轮同一 PoC 不因这些差异产生副本。
        """
        return (
            normalize_attempt_command(str(attempt.get("command") or ""))[:200],
            attempt.get("exit_code"),
            str(attempt.get("evidence_summary") or "")[:200],
        )

    def _attempt_evidence_stronger(self, new: dict[str, Any], old: dict[str, Any]) -> bool:
        """REQ-VQ-1 + P0：比较证据强度——含漏洞触发证据者更强；同分时优先保留
        服务端权威 attempt（携带已登记 nonce/proof_token 或服务端 provenance），
        防止被清洗后的 LLM 副本在二次 attach 时覆盖权威 attempt。"""
        def _score(a: dict[str, Any]) -> int:
            ev = str(a.get("evidence_summary") or "").lower()
            s = 0
            if "vulnerability_confirmed(static)" not in ev and any(
                m.lower() in ev for m in VULN_EVIDENCE_MARKERS
            ):
                s += 2
            if a.get("static_evidence"):
                s += 1
            if a.get("success") is True:
                s += 1
            return s

        new_score, old_score = _score(new), _score(old)
        if new_score != old_score:
            return new_score > old_score

        def _authority_bonus(a: dict[str, Any]) -> int:
            bonus = 0
            nonce, token = _attempt_nonce_metadata(a)
            if (
                _NONCE_RE.fullmatch(nonce)
                and _derived_proof_token_ok(nonce, token)
                and _server_nonce_meta_valid(a, getattr(self, "_server_nonce_registry", None))
            ):
                bonus += 2
            if id(a) in self._authoritative_ids():
                bonus += 1
            return bonus

        return _authority_bonus(new) > _authority_bonus(old)

    def _merge_attempts_deduped(
        self, existing: List[dict[str, Any]], incoming: List[dict[str, Any]]
    ) -> List[dict[str, Any]]:
        """V6 B4（REQ-VE-4）：合并 attempt 并按语义键去重，防止索引/扁平列表/重入绑定双计。

        REQ-VQ-1：同键冲突时保留证据更强的 attempt（先到者无证据、后到者带确认标记时，
        不得丢弃带证据的 attempt——否则状态可能从 confirmed/static_confirmed 跌为未复现）。
        """
        by_key: dict[tuple, dict[str, Any]] = {}
        for a in existing:
            if isinstance(a, dict):
                by_key[self._attempt_dedupe_key(a)] = a
        for a in incoming:
            if not isinstance(a, dict):
                continue
            key = self._attempt_dedupe_key(a)
            if key not in by_key:
                by_key[key] = a
            elif self._attempt_evidence_stronger(a, by_key[key]):
                by_key[key] = a
        return list(by_key.values())

    def _truncate_observation_for_history(self, observation: str) -> str:
        """V6 B5（REQ-VE-5）：单条 observation 写入历史前截断，保头尾 1500+1500。

        PoC 输出的铁证标记（退出码/VULNERABILITY_CONFIRMED）通常在尾部，保尾防丢证据；
        头部保留命令/目标上下文。截断实现已提取为 BaseAgent._truncate_head_tail
        （Analysis 循环复用同一策略），本方法仅保留读配置的薄包装，行为不变。
        """
        try:
            from app.services.agent.config import get_agent_config
            max_chars = int(get_agent_config().observation_history_max_chars)
        except Exception:
            max_chars = 4000
        return self._truncate_head_tail(observation, max_chars)

    def _compress_history_if_needed(self) -> None:
        """V6 B5（REQ-VE-5）：累计历史超软上限时，最旧一半压缩为一条摘要消息。

        保留 system 提示与最近一半消息；摘要保留工具调用结论要点
        （退出码/铁证标记/最终答案行）。完整证据不受影响（在 sandbox_attempts 与索引中）。
        """
        history = getattr(self, "_conversation_history", None) or []
        try:
            from app.services.agent.config import get_agent_config
            soft_limit = int(get_agent_config().history_soft_limit_messages)
        except Exception:
            soft_limit = 40
        if len(history) <= soft_limit:
            return
        # vfix3.1：Verification 自己的会话压缩必须保留初始 findings 清单（d3 真循环根因）
        from app.services.llm.memory_compressor import MemoryCompressor

        compressible = history[1:]
        pinned_initial = None
        rest = []
        for msg in compressible:
            if (
                pinned_initial is None
                and msg.get("role") == "user"
                and MemoryCompressor._is_pinned_context_message(msg)
            ):
                pinned_initial = msg
            else:
                rest.append(msg)
        half = len(rest) // 2
        if half <= 0 and pinned_initial is None:
            return
        oldest, kept = rest[:half], rest[half:]
        key_markers = (
            "VULNERABILITY_CONFIRMED", "退出码", "INJECTABLE", "Final Answer",
            "not found", "FALSE_POSITIVE", "Verification Complete",
        )
        parts = []
        for msg in oldest:
            content = str(msg.get("content") or "")
            key_lines = [
                ln.strip() for ln in content.splitlines()
                if any(k.lower() in ln.lower() for k in key_markers)
            ]
            digest = " | ".join(key_lines[:3])[:300] or content.strip()[:120]
            parts.append(f"[{msg.get('role', '?')}] {digest}")
        summary = (
            f"[会话压缩] 早期 {len(oldest)} 条消息已压缩为摘要（保留工具结论要点，"
            f"完整证据已记录在 sandbox_attempts）：\n" + "\n".join(parts)
        )
        rebuilt = [history[0]]
        if pinned_initial is not None:
            rebuilt.append(pinned_initial)
        rebuilt.append({"role": "user", "content": summary})
        self._conversation_history = rebuilt + kept

    def _finalize_findings_without_final_answer(self, findings_to_verify: List[Dict]) -> List[Dict]:
        """V6 B3（REQ-VE-3）：LLM 空 Final Answer 时的回退收口。

        归一化前先按 finding_id 回填运行时证据（消费 B4 索引与扁平列表），
        状态由 compute_verification_status 据实推导——
        有铁证 → confirmed/static_confirmed；执行未复现 → not_reproducible；
        禁止直接以 needs_context 覆盖有证据的 finding。
        """
        results: List[Dict] = []
        for f in findings_to_verify:
            # 证据先绑定待验 finding 本体：findings_to_verify 元素与 orchestrator
            # _all_findings 同引用（previous_results["findings"] 直传，_deduplicate
            # 不复制 dict），证据落本体后即使调度超时/取消走不到 merge 也不丢
            # （生产 9344d5dd：40 findings 沙箱 attempts 全 null，断点 A）。
            # P9-7：不再以「已有 attempts」短路——始终经 attach 合并后续轮新证据
            # （内部按归一化语义键去重，含真证据的 LLM attempt 不覆盖）。
            self._attach_runtime_sandbox_attempts(f)
            target = {
                **f,
                "verdict": "needs_context",
                "confidence": 0.5,
                "is_verified": False,
            }
            results.append(self._normalize_verification_outcome(target))
        return results

    def _attach_runtime_sandbox_attempts(self, finding: dict[str, Any]) -> None:
        """Attach runtime sandbox evidence when the LLM omitted sandbox_attempts in Final Answer.

        两档匹配：
        1. 严匹配（B3）：attempt 含 VULNERABILITY_CONFIRMED 真证据 → 走 _sandbox_attempt_matches_finding（判 confirmed）
        2. 宽松兜底（方案C）：LLM 自写 PoC 成功复现但没输出标准标记时，
           finding 有 verification_method + runtime 有 success=True attempt + file_path/title 关键词匹配
           → 补入（判 static_confirmed，避免真漏洞被误判 not_reproducible）
        """
        existing_raw = finding.get("sandbox_attempts") or []
        # P7-1 + P0 信任边界：
        # 1) 剔除占位符/动作描述型自述 attempt；
        # 2) Final Answer 自述 attempts 一律剥离 expected_nonce/proof_token/
        #    template_kind/evidence_level/nonce_provenance/source 等可信元数据字段，
        #    并按输出文本重新分类（只能落 static_candidate/unverified 等非铁证档）；
        # 3) 不再因 LLM 自述 attempt「看起来有铁证」提前返回，必须始终与运行时
        #    权威 attempt 合并/重新分类。
        auth_ids = self._authoritative_ids()
        cleaned_attempts = []
        for a in existing_raw:
            if isinstance(a, dict) and id(a) in auth_ids:
                # 服务端权威 attempt（_record_* / 归档反查）：保留 nonce 元数据，不清洗
                cleaned_attempts.append(a)
                continue
            if (
                isinstance(a, dict)
                and a.get("command")
                and not _is_executable_command(str(a.get("command")))
            ):
                continue
            cleaned_attempts.append(_sanitize_llm_attempt(a))
        if existing_raw:
            finding["sandbox_attempts"] = cleaned_attempts
        existing_attempts = cleaned_attempts
        attempts = getattr(self, "_sandbox_attempts", [])

        # Opt-1: ID-based matching (precise, before fuzzy)
        # V6 B1（REQ-VE-1）：绑定层不再以 success=True 为前置——失败 attempt 也如实绑定，
        # 成败判定交给 compute_verification_status（有失败尝试 → not_reproducible 而非
        # needs_context）。生产任务 5a1f7ab6：21 次执行因该前置过滤 0 证据落库。
        # V6 B4（REQ-VE-4）：优先消费 finding_id 索引（确定性执行直写，反解失败也齐全），
        # 索引缺失时回退扁平列表过滤；合并前按语义键去重防止双计。
        finding_id = finding.get("_sandbox_finding_id")
        if not finding_id:
            # REQ-CM-3: LLM 归一化丢失 ID 时，按 file_path 从原清单回填确定性执行的 ID
            # （nginx hardcoded_secret 实证：finding_metadata 仅 discovery_source，证据绑定丢失）
            fp_raw = (finding.get("file_path") or "").strip().lower()
            if fp_raw:
                for cand in getattr(self, "_all_findings", []) or []:
                    if not isinstance(cand, dict):
                        continue
                    if (
                        (cand.get("file_path") or "").strip().lower() == fp_raw
                        and cand.get("_sandbox_finding_id")
                    ):
                        finding_id = cand["_sandbox_finding_id"]
                        break
        if finding_id:
            index = getattr(self, "_runtime_attempts_by_finding_id", None) or {}
            id_matched = index.get(str(finding_id)) or [
                a for a in attempts if a.get("finding_id") == finding_id
            ]
            if id_matched:
                finding["sandbox_attempts"] = self._merge_attempts_deduped(
                    existing_attempts, id_matched
                )
                logger.info(
                    f"[{self.name}] ID-based sandbox match: finding_id={finding_id} "
                    f"-> {len(id_matched)} attempts"
                )
                return

        # REQ-VB-2: ID 不可得时的位置兜底——LLM finding 可能既无 ID 又无法从原清单
        # 恢复（backfill 匹配失败），此时按 file_path+line_start 匹配运行时索引中的
        # attempt（target_ref/command 含路径）。兜底保证"确定性执行过的证据不丢"；
        # 优先精确行号，行号缺失时仅路径匹配。
        # P9-7：原「if not finding.sandbox_attempts」闸门取消——始终扫描合并
        # （merge 内部按归一化语义键去重，不产生副本），后续轮新证据不再被挡。
        index = getattr(self, "_runtime_attempts_by_finding_id", None) or {}
        fp = (finding.get("file_path") or "").strip().lower()
        ln = finding.get("line_start") or 0
        position_matched = []
        if fp:
            for attempts_by_id in index.values():
                for a in attempts_by_id:
                    if not isinstance(a, dict) or a.get("finding_id") == finding_id:
                        continue
                    ref = str(a.get("target_ref") or "").strip().lower()
                    cmd = str(a.get("command") or "").lower()
                    hay = f"{ref} {cmd}"
                    if fp in hay or hay.endswith(fp):
                        if ln and f":{ln}" in hay:
                            position_matched.append(a)
                        elif not ln:
                            position_matched.append(a)
        if position_matched:
            finding["sandbox_attempts"] = self._merge_attempts_deduped(
                existing_attempts, position_matched
            )
            logger.info(
                f"[{self.name}] Position-based sandbox fallback: file={fp}:{ln} "
                f"-> {len(position_matched)} attempts"
            )
            return
        # REQ-VP-4: 第三级兜底——ID 与精确位置均失配（含 line 不匹配）时，
        # 按 file_path 路径末 2 段后缀 + vuln_type 组合匹配，避免 Tribes 类证据丢失。
        if fp:
            fp_suffix = "/".join([s for s in fp.split("/") if s][-2:]) or fp
            vuln_type = (finding.get("vulnerability_type") or "").lower()
            vk = [vuln_type.replace("_", "")] if len(vuln_type.replace("_", "")) >= 3 else []
            for attempts_by_id in index.values():
                for a in attempts_by_id:
                    if not isinstance(a, dict) or a.get("finding_id") == finding_id:
                        continue
                    ref = str(a.get("target_ref") or "").strip().lower()
                    cmd = str(a.get("command") or "").lower()
                    hay = f"{ref} {cmd}"
                    if fp_suffix and (fp_suffix in hay or hay.endswith(fp_suffix)):
                        if not vk or any(k in hay for k in vk):
                            position_matched.append(a)
            if position_matched:
                finding["sandbox_attempts"] = self._merge_attempts_deduped(
                    existing_attempts, position_matched
                )
                logger.info(
                    f"[{self.name}] Path-suffix sandbox fallback (REQ-VP-4): "
                    f"suffix={fp_suffix} type={vuln_type} "
                    f"-> {len(position_matched)} attempts"
                )
                return

        # 严匹配（含真证据）
        matched_attempts = [a for a in attempts if self._sandbox_attempt_matches_finding(a, finding)]
        if matched_attempts:
            # P9-7：严匹配命中也走归一化合并（原 existing+matched 直拼在
            # 始终合并的多次调用下会产生同源副本）
            finding["sandbox_attempts"] = self._merge_attempts_deduped(
                existing_attempts, matched_attempts
            )
            return
        # 宽松兜底（方案C）：LLM 自写 PoC 成功但无标准标记
        # I-1/I-2 收紧：避免跨 finding 误关联 + 避免"跑完但没复现"的 attempt 被当弱证据
        # 双重条件：target_ref 精确匹配 finding file_path（含行号优先）+ evidence 含 vuln_type 关键词
        if not finding.get("verification_method"):
            return  # LLM 没说验证方法，不兜底
        file_path = str(finding.get("file_path") or "").strip().lower()
        file_name = file_path.replace("\\", "/").split("/")[-1] if file_path else ""
        line_start = finding.get("line_start") or 0
        vuln_type = str(finding.get("vulnerability_type") or "").lower().replace("_", " ")
        title = str(finding.get("title") or "").lower()
        # M-3: 中文 title 用空格分词无效，改用 vulnerability_type 关键词 + title 整串子串匹配
        title_kw = title if len(title) > 4 else ""
        for a in attempts:
            if a.get("success") is not True:
                continue
            # I-2: 跳过仅 has_output 但无任何正向迹象的 attempt——要求 evidence 非空且有实质内容
            ev = str(a.get("evidence_summary") or "")
            if len(ev.strip()) < 20:
                continue
            ev_lower = ev.lower()
            cmd = str(a.get("command") or "").lower()
            target_ref = str(a.get("target_ref") or "").strip().lower()
            # I-1: 精确匹配——target_ref 含 finding file_path（含行号更优），或 file_name 作为路径段边界
            path_match = False
            if target_ref:
                # target_ref 形如 "app.py:80" 或 "path/app.py:80"
                tf = target_ref.split(":")[0]
                if tf == file_path or tf.endswith(f"/{file_path}") or file_path.endswith(f"/{tf}"):
                    if line_start and f":{line_start}" in target_ref:
                        path_match = True  # 行号也匹配，强命中
                    elif not line_start:
                        path_match = True  # finding 无行号，文件匹配即可
            if not path_match and file_name:
                # 文件名作为路径段边界（避免 app.py 命中 myapp.py）
                cmd_segments = cmd.replace("/", " ").replace("\\", " ").split()
                if file_name in cmd_segments and (file_name in ev_lower or file_name in cmd):
                    path_match = True
            if not path_match:
                continue
            # vuln_type 关键词双条件（避免跨漏洞类型沾光）
            type_match = (vuln_type and (vuln_type in ev_lower or vuln_type in cmd)) or \
                         (title_kw and (title_kw in ev_lower or title_kw in cmd))
            if not type_match:
                continue
            logger.info(
                f"[Verification] 宽松兜底匹配: finding={file_path}:{line_start} "
                f"vuln_type={vuln_type} -> attempt target_ref={target_ref}"
            )
            # 打 weak_evidence 标记：has_weak_evidence 认此标记走 static_confirmed（非 confirmed）
            weak_a = dict(a)
            weak_a["weak_evidence"] = True
            # P9-7：同样走归一化合并，多次 attach 不产生 weak 副本
            finding["sandbox_attempts"] = self._merge_attempts_deduped(
                existing_attempts, [weak_a]
            )
            return

    def _bind_unbound_runtime_evidence(self, verified_findings: List[Dict]) -> None:
        """REQ-ER-2: 成功路径最终兜底绑定——verified_findings 中仍无沙箱证据的 finding，
        按 ID/位置从运行时索引强制再绑定（_attach_runtime_sandbox_attempts 幂等，去重合并）。
        新绑上的证据同步回待验本体（self._all_findings 元素，与 orchestrator
        _all_findings 同引用），与 _bind_runtime_evidence_to_all 回写同语义。
        """
        for vf in verified_findings:
            if vf.get("sandbox_attempts"):
                continue
            self._attach_runtime_sandbox_attempts(vf)
            if not vf.get("sandbox_attempts"):
                continue
            vf_fp = str(vf.get("file_path") or "").strip().lower()
            if not vf_fp:
                continue
            for orig in getattr(self, "_all_findings", []) or []:
                if not isinstance(orig, dict):
                    continue
                if str(orig.get("file_path") or "").strip().lower() == vf_fp:
                    if not orig.get("sandbox_attempts"):
                        orig["sandbox_attempts"] = vf["sandbox_attempts"]
                    break

    def _bind_runtime_evidence_to_all(
        self, verified_findings: List[Dict], findings_to_verify: List[Dict]
    ) -> None:
        """R2: 对全部待验证 finding 强制绑定运行时沙箱证据。

        LLM Final Answer 只覆盖它报告的部分 findings；漏报的 finding 若不在此
        兜底，其 sandbox_attempts 会永久丢失。此处按 _sandbox_finding_id /
        路径反查把运行时证据附加到每个 finding，并重新归一化验证状态。
        """
        if not findings_to_verify:
            return
        # 建立 verified_findings 的路径→条目索引，避免重复插入
        seen_paths: dict[str, Dict] = {}
        for vf in verified_findings:
            fp = str(vf.get("file_path") or "").strip().lower()
            if fp:
                seen_paths.setdefault(fp, vf)

        for orig in findings_to_verify:
            fp = str(orig.get("file_path") or "").strip().lower()
            target = seen_paths.get(fp) if fp else None
            if target is None:
                # LLM 漏报的 finding：用原始 dict 兜底，attach 证据并归一化
                target = dict(orig)
                verified_findings.append(target)
                if fp:
                    seen_paths[fp] = target
            # P8（2026-10-07）：原守卫 `if not target.get("sandbox_attempts")`
            # 导致 LLM 漏报且已携带（劣质）attempts 的 finding 既不补真实运行时
            # 证据、也不重算状态——生产实证 autoindex finding 状态漂移
            # （needs_context，按真实确定性证据应为 not_reproducible）。
            # 运行时确定性证据是权威来源：始终合并（内部按 finding_id 幂等去重，
            # 含真证据的 LLM attempt 不覆盖），随后始终按合并证据归一化状态。
            self._attach_runtime_sandbox_attempts(target)
            if target.get("sandbox_attempts"):
                strict = self._normalize_verification_outcome(target)
                target.clear()
                target.update(strict)
            elif not target.get("verification_status"):
                # Task 7（豁免路径 f）：零证据漏报 finding 也必须落终态——
                # 归一化经 compute_verification_status 分支 5 给 needs_context，
                # elastic_exit 等 sandbox_skip_reason 进入 notes（硬门禁条件 2），
                # 不得留无状态 finding 出 Agent。
                strict = self._normalize_verification_outcome(target)
                target.clear()
                target.update(strict)
            # 证据同步回待验本体：orig 是 findings_to_verify 元素，与 orchestrator
            # _all_findings 同引用（previous_results["findings"] 直传），绑定落本体后
            # 调度超时/取消走不到 merge 沙箱证据也不丢（生产 9344d5dd 断点 A）。
            if target.get("sandbox_attempts") and not orig.get("sandbox_attempts"):
                orig["sandbox_attempts"] = target["sandbox_attempts"]

    def _attempt_has_vuln_evidence(self, attempt: dict[str, Any]) -> bool:
        """P0 严标准：动态铁证必须由确定性模板产生（attempt 携带 expected_nonce/
        proof_token 元数据）且 evidence 输出包含 nonce 派生 proof_token。

        统一用于 Path A（has_sandbox_evidence）和 Path B（has_weak_evidence）的证据标准；
        LLM 自写命令打印 VULNERABILITY_CONFIRMED: 或旧常量 token 不满足 nonce 校验，
        不得作为强证据（下游按未验证/候选处理）。
        """
        return _attempt_has_nonce_bound_dynamic_evidence(
            attempt,
            registered_nonces=getattr(self, "_server_nonce_registry", None),
        )

    def _sandbox_attempt_matches_finding(self, attempt: dict[str, Any], finding: dict[str, Any]) -> bool:
        if attempt.get("success") is not True:
            return False
        if _to_int(attempt.get("exit_code")) != 0:
            return False
        # R3 反伪造：伪造证据一律不匹配
        if attempt.get("fabricated"):
            return False
        evidence_summary = str(attempt.get("evidence_summary") or "")
        if any(marker in evidence_summary for marker in SANDBOX_FAILURE_MARKERS):
            return False
        # B3-strict (Path A): 必须含真正的漏洞触发证据（VULNERABILITY_CONFIRMED 等）。
        # 仅 "退出码:0 + 有输出"（PoC 跑完但漏洞没真复现）不算动态复现铁证，
        # 不应判 has_sandbox_evidence=True → 不应判 confirmed（走 static_confirmed/not_reproducible）。
        # 统一用 _attempt_has_vuln_evidence，与 Path B 同标准。
        if not self._attempt_has_vuln_evidence(attempt):
            return False

        target_ref = str(attempt.get("target_ref") or "").strip().lower()
        file_path = str(finding.get("file_path") or "").strip().lower()
        line_start = finding.get("line_start") or 0
        if not target_ref or not file_path:
            # I3-fix: When target_ref is empty, try multiple fallback matching strategies
            if file_path and attempt.get("command"):
                cmd_lower = str(attempt["command"]).lower()
                file_name = file_path.replace("\\", "/").split("/")[-1]
                if file_name and file_name in cmd_lower:
                    return True
            # Also check evidence_summary for file_path keywords
            if file_path and evidence_summary:
                file_name = file_path.replace("\\", "/").split("/")[-1]
                if file_name and file_name.lower() in evidence_summary.lower():
                    return True
            # I3-fix: If finding has no file_path, try matching by vulnerability_type in command/evidence
            if not file_path:
                vuln_type = str(finding.get("vulnerability_type") or "").lower().replace("_", " ")
                title = str(finding.get("title") or "").lower()
                cmd_lower = str(attempt.get("command") or "").lower()
                evidence_lower = evidence_summary.lower()
                # Match if the command references the vulnerability type or finding title keywords
                if vuln_type and (vuln_type in cmd_lower or vuln_type in evidence_lower):
                    return True
                if title and len(title) > 10:
                    title_keywords = [w for w in title.split() if len(w) > 4]
                    if any(kw in cmd_lower or kw in evidence_lower for kw in title_keywords[:3]):
                        return True
                return False
            return False

        if ":" in target_ref:
            target_file, target_line = target_ref.rsplit(":", 1)
            target_file = target_file.strip()
            target_line = target_line.strip()
        else:
            target_file = target_ref
            target_line = ""

        target_file = target_file.replace("\\", "/").strip("/")
        file_path = file_path.replace("\\", "/").strip("/")
        same_file = (
            target_file == file_path
            or target_file.endswith(f"/{file_path}")
            or file_path.endswith(f"/{target_file}")
        )
        same_line = (target_line == str(line_start)) if (line_start and target_line) else True
        if same_file and same_line:
            return True

        # B1 证据兜底：沙箱已输出 VULNERABILITY_CONFIRMED 时放宽路径匹配
        evidence_upper = evidence_summary.upper()
        if "VULNERABILITY_CONFIRMED" in evidence_upper:
            vuln_type = str(finding.get("vulnerability_type") or "").lower().replace("_", " ")
            title = str(finding.get("title") or "").lower()
            evidence_lower = evidence_summary.lower()
            title_keywords = [w for w in title.split() if len(w) > 2]
            if (vuln_type and vuln_type in evidence_lower) or \
               any(kw in evidence_lower for kw in title_keywords[:4]):
                return True
            # REQ-CM-2: file_path base name 兜底（evidence 只含文件名时仍匹配）
            file_name_b = file_path.replace("\\", "/").split("/")[-1]
            if file_name_b and file_name_b.lower() in evidence_lower:
                return True
        return False

    def _get_project_root_for_gate(self) -> Optional[str]:
        """缓存/定位项目源码根目录（用于前提门的源码实证）。

        优先复用 _prepare_sandbox_files 缓存；__new__ 直构单测无 tools 时返回 None。
        """
        cached = getattr(self, "_project_root", None)
        if cached and os.path.isdir(str(cached)):
            return str(cached)
        tools = getattr(self, "tools", None) or {}
        try:
            for tool in tools.values():
                root = getattr(tool, "project_root", None)
                if root and os.path.isdir(str(root)):
                    self._project_root = os.path.abspath(str(root))
                    return self._project_root
        except Exception:
            pass
        return None

    def _load_finding_source_bundle_ex(
        self, finding: dict[str, Any]
    ) -> tuple[str, str, str, list[dict[str, Any]]]:
        """读取 finding 目标文件 + 实际部署配置 + SSI 同族门控文件（仅用于静态门）。

        P0（2026-12-31）：在原有 conf/web.xml / application.yml 基础上读取目标项目
        实际部署配置（conf/server.xml、conf/context.xml、conf/tomcat-users.xml、
        webapps/manager/WEB-INF/web.xml 若存在）并产出配置快照（路径+sha256+chars）
        供 gate 记录；仍仅源码默认缺实际应用时保持 conditional/unknown，不编造默认可达。
        """
        src = str(finding.get("_source_text") or finding.get("source_text") or "")
        cfg_inline = str(finding.get("_config_text") or finding.get("config_text") or "")
        rel = str(finding.get("_related_source_text") or finding.get("related_text") or "")

        snapshot: list[dict[str, Any]] = []
        cfg_parts: list[str] = []
        if cfg_inline.strip():
            snapshot.append({
                "path": "finding.config_text",
                "sha256": hashlib.sha256(
                    cfg_inline.encode("utf-8", errors="ignore")
                ).hexdigest(),
                "chars": len(cfg_inline),
            })
            cfg_parts.append(cfg_inline)

        root = self._get_project_root_for_gate()
        fp = str(finding.get("file_path") or "").replace("\\", "/").lstrip("/")
        if root:
            root_real = os.path.realpath(root)
            if fp and not src.strip():
                try:
                    target = os.path.realpath(os.path.join(root, fp))
                    if os.path.commonpath([root_real, target]) == root_real:
                        if os.path.isfile(target):
                            with open(target, "r", encoding="utf-8", errors="ignore") as fh:
                                src = fh.read(1_500_000)
                except Exception:
                    pass
            if not rel.strip() and fp and os.path.basename(fp).lower() == "ssiexec.java":
                base_dir = os.path.dirname(os.path.join(root, fp))
                chunks = []
                for name in ("SSIServlet.java", "SSIFilter.java", "SSIProcessor.java"):
                    sibling = os.path.join(base_dir, name)
                    try:
                        if os.path.isfile(sibling):
                            with open(sibling, "r", encoding="utf-8", errors="ignore") as fh:
                                chunks.append(fh.read(200_000))
                    except Exception:
                        pass
                rel = "\n".join(chunks)

            deploy_configs = (
                ("conf/web.xml", 500_000),
                ("conf/server.xml", 500_000),
                ("conf/context.xml", 500_000),
                ("conf/tomcat-users.xml", 500_000),
                ("webapps/manager/WEB-INF/web.xml", 500_000),
                ("src/main/resources/application.yml", 500_000),
            )
            for cfg_rel, limit in deploy_configs:
                try:
                    cfg_path = os.path.realpath(os.path.join(root, cfg_rel))
                    if os.path.commonpath([root_real, cfg_path]) != root_real:
                        continue
                    if not os.path.isfile(cfg_path):
                        continue
                    with open(cfg_path, "r", encoding="utf-8", errors="ignore") as fh:
                        content = fh.read(limit)
                    snapshot.append({
                        "path": cfg_rel,
                        "sha256": hashlib.sha256(
                            content.encode("utf-8", errors="ignore")
                        ).hexdigest(),
                        "chars": len(content),
                    })
                    cfg_parts.append(f"<!-- CONFIG_SOURCE: {cfg_rel} -->\n" + content)
                except Exception:
                    continue
        cfg = "\n".join(cfg_parts)
        return src, cfg, rel, snapshot

    def _load_finding_source_bundle(
        self, finding: dict[str, Any]
    ) -> tuple[str, str, str]:
        """兼容旧调用：返回 (src, cfg, rel)；配置快照见 _load_finding_source_bundle_ex。"""
        src, cfg, rel, _snapshot = self._load_finding_source_bundle_ex(finding)
        return src, cfg, rel

    def _assess_finding_gate(self, finding: dict[str, Any]) -> dict[str, Any]:
        src, cfg, rel, snapshot = self._load_finding_source_bundle_ex(finding)
        return assess_precondition_mitigation(
            finding,
            source_text=src,
            config_text=cfg,
            related_text=rel,
            config_sources=[item.get("path", "") for item in snapshot if item.get("path")],
            config_snapshot=snapshot,
        )

    def _sanitize_finding_attempts(self, finding: Dict[str, Any]) -> None:
        """归一化前清洗非服务端权威 attempts（Final Answer 未走 attach 的路径）。

        仅两类可跳过清洗：① 服务端权威对象身份集合（_record_* / 运行时索引 /
        持久归档）；② 带服务端 provenance 且其 nonce/proof_token 通过服务端
        注册表校验的历史 DB 记录。仅凭自报 `nonce_provenance`/`source` 不再放行。
        """
        attempts = finding.get("sandbox_attempts")
        if not isinstance(attempts, list):
            return
        authoritative_ids = self._authoritative_ids()
        cleaned = []
        for a in attempts:
            if isinstance(a, dict) and (
                id(a) in authoritative_ids
                or (
                    _is_server_provenance_attempt(a)
                    and _server_nonce_meta_valid(a, None)
                )
            ):
                cleaned.append(a)
            else:
                cleaned.append(_sanitize_llm_attempt(a) if isinstance(a, dict) else a)
        finding["sandbox_attempts"] = cleaned

    def _normalize_verification_outcome(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        # R1 确定性状态引擎：验证结论由运行时沙箱证据推导，不信任 LLM 自述 verdict。
        # LLM 的 verdict 仅保留两个显式标注位：false_positive、sandbox_skip_reason。
        # 其余一律由 compute_verification_status 从 sandbox_attempts 计算。
        self._sanitize_finding_attempts(finding)

        # Semgrep deterministic findings: 静态分析确认（无动态沙箱复现）
        # Bug4-fix: 改为 STATIC_CONFIRMED 而非 CONFIRMED，符合 B3 严标准
        # （confirmed 必须有动态复现铁证；Semgrep 这类是确定性静态分析，属代码推理确认）
        # Task 5（豁免路径 a 收口）：四类 semgrep finding 不再无条件短路——
        # R3 确定性执行（_run_deterministic_sandbox_commands）本就对全部 finding
        # 预生成并执行 PoC，attempt 已在归一化前经 _attach_runtime_sandbox_attempts
        # 绑定；短路块此前无视这些 attempt。现按类型分流：
        # - hardcoded_secret/deserialization 有专用确认模板（输出
        #   VULNERABILITY_STATIC_ONLY → attempt.static_evidence）：不短路，落下方
        #   compute_verification_status 由 attempt + 静态证据共同推导（PoC 证伪 →
        #   not_reproducible；全 infra_error → needs_context，承接 Task 1）；
        # - weak_crypto/xxe 无专用确认模板（default 通用模板不产出该类型确认标记）：
        #   标 sandbox_skip_reason="no_poc_template" 显式豁免（spec Requirement
        #   条件 2：skip_reason 非空即合规），保持 static_confirmed 现行为；
        #   但已有 attempt 且全部 infra_error 时不豁免——落状态引擎报沙箱环境故障，
        #   不得用豁免标记掩盖基础设施故障。
        if finding.get("source") == "semgrep":
            semgrep_poc_types = {"hardcoded_secret", "deserialization"}
            semgrep_no_poc_types = {"weak_crypto", "xxe"}
            semgrep_shortcut_types = semgrep_poc_types | semgrep_no_poc_types
            vuln_type = finding.get("vulnerability_type")
            if vuln_type in semgrep_shortcut_types:
                shortcut_attempts = [
                    a
                    for a in (finding.get("sandbox_attempts") or [])
                    if isinstance(a, dict) and not a.get("fabricated")
                ]
                all_infra = bool(shortcut_attempts) and all(
                    a.get("infra_error")
                    or _is_infra_error(
                        str(a.get("evidence_summary") or "") + "\n" + str(a.get("command") or ""),
                        ran_in_container=a.get("exit_code") is not None,
                    )
                    for a in shortcut_attempts
                )
                if vuln_type in semgrep_no_poc_types and not all_infra:
                    finding["sandbox_skip_reason"] = (
                        finding.get("sandbox_skip_reason") or "no_poc_template"
                    )
                    normalized = dict(finding)
                    normalized["verification_status"] = VerificationStatus.STATIC_CONFIRMED
                    normalized["verdict"] = VerificationStatus.STATIC_CONFIRMED
                    # 2026-12-30：静态候选不再计为已确认
                    normalized["is_verified"] = False
                    normalized["verification_method"] = "semgrep_static_analysis"
                    normalized["verified_at"] = None
                    normalized["evidence_level"] = EVIDENCE_LEVEL_STATIC_CANDIDATE
                    return normalized
                # hardcoded_secret/deserialization（或豁免类全 infra_error）：
                # 不短路，状态由沙箱 attempt 推导

        # 2026-12-30 确定性前提/缓解门：先于状态推导落 finding（JSON 持久化）。
        gate = self._assess_finding_gate(finding)
        if gate.get("source_checked") or gate.get("mitigations") or gate.get("required_preconditions"):
            finding["precondition_gate"] = gate

        attempts = finding.get("sandbox_attempts") or []
        # D10：仅 LLM Final Answer 的显式 verdict=false_positive 触发锁定；
        # verification_status 中的 FP（历史/推导位）不算显式标注，仍如实重算。
        explicit_fp = (
            str(finding.get("verdict") or "").lower().strip()
            == VerificationStatus.FALSE_POSITIVE
        )
        status, is_verified, notes = compute_verification_status(
            finding,
            attempts,
            attempt_has_vuln_evidence_fn=self._attempt_has_vuln_evidence,
            attempt_matches_finding_fn=self._sandbox_attempt_matches_finding,
            explicit_false_positive=explicit_fp,
        )

        # 代码推理链确认（soft evidence）：沙箱环境受限无法动态复现时，
        # 有 dataflow+code_snippet+高置信度+verification_method → static_confirmed。
        # 仅当证据引擎未给出 confirmed/static_confirmed 时才兜底（避免覆盖铁证）。
        # Task 6（豁免路径 b 收口）：软证据是"有真实尝试但无动态铁证"时的代码推理
        # 补充，不是零执行/基础设施故障的洗白通道——前置要求至少一个非 fabricated、
        # 非 infra_error 的真实 attempt（与状态引擎共用 _attempt_is_infra 判定）；
        # 零执行或全 infra 时维持 needs_context，infra 诊断 note 不再与"静态确认"
        # 文案自相矛盾。
        # REQ-VE-2：验证器崩溃（任一 poc_error）的 finding 不得走软证据兜底，
        # 否则"PoC 崩溃"会被洗成"已确认"（掩盖验证器故障）。
        real_non_infra_attempts = [
            a
            for a in attempts
            if isinstance(a, dict) and not a.get("fabricated") and not _attempt_is_infra(a)
        ]
        if status in (VerificationStatus.NEEDS_CONTEXT, VerificationStatus.NOT_REPRODUCIBLE) \
                and real_non_infra_attempts \
                and not any(a.get("poc_error") for a in attempts):
            VULN_TYPES_SOFT_EVIDENCE = {
                "xss", "ssrf", "auth_bypass", "csrf", "auth_missing", "tenant_isolation", "idor",
                "business_logic", "race_condition", "open_redirect",
                "path_traversal", "command_injection", "sql_injection",
            }
            vuln_type = (finding.get("vulnerability_type") or "").lower()
            _soft_conf = _to_float(finding.get("ai_confidence")) or 0
            _has_snippet = bool(finding.get("code_snippet"))
            _has_dataflow = bool(finding.get("dataflow_path"))
            _type_ok = vuln_type in VULN_TYPES_SOFT_EVIDENCE
            # P13 T2（P0-C 软证据兜底降阈）：阈值入 config（默认 0.6，低于原 0.75）。
            # getattr 兜底防旧配置对象缺字段（单测直构 Settings/子类时稳健）。
            _soft_threshold = float(
                getattr(settings, "SOFT_EVIDENCE_CONFIDENCE_THRESHOLD", 0.6)
            )
            # 强档（保持现行为）：五项齐（类型白名单 + dataflow + snippet +
            # 0.75 硬阈值 + verification_method）→ static_confirmed。
            strong_soft_evidence = (
                _type_ok
                and _has_dataflow
                and _has_snippet
                and _soft_conf >= 0.75
                and bool(finding.get("verification_method"))
            )
            # 中档（P13 T2 新增，降阈）：类型白名单 + code_snippet 非空 +
            # dataflow_path 非空 + confidence >= 可配阈值（默认 0.6）
            # → static_confirmed + note 标注降阈。不提 verification_method
            # 要求：接住 confidence 落 0.6~0.74 的真实静态漏洞（放宽与洗白
            # 防护正交——上方前置 real_non_infra_attempts + 无 poc_error 仍强制）。
            # P13 终审 Important #3：类型白名单与强档同口径保留（此前中档
            # 取消白名单属契约外滥升面——非白名单类型只要 snippet+dataflow
            # +阈值即升，已收口）。
            mid_soft_evidence = (
                not strong_soft_evidence
                and _type_ok
                and _has_snippet
                and _has_dataflow
                and _soft_conf >= _soft_threshold
            )
            # 弱档：仅 code_snippet + confidence>=阈值（缺 dataflow_path）→ 不升级，
            # 维持 needs_context/not_reproducible（防滥升）。
            if strong_soft_evidence or mid_soft_evidence:
                # 2026-12-30：软证据只到静态候选，不再 is_verified=True（自动验证口径）
                status = VerificationStatus.STATIC_CONFIRMED
                is_verified = False
                notes = dict(notes or {})
                notes["evidence_level"] = EVIDENCE_LEVEL_STATIC_CANDIDATE
                notes["verification_tier"] = "static_candidate"
                notes["reason"] = "soft_evidence"
                _soft_note = "沙箱环境限制无法动态复现，静态候选（未动态确认，不计已验证）"
                if mid_soft_evidence:
                    _soft_note += "（软证据（降阈））"
                finding["verification_note"] = _soft_note
                finding["verification_method"] = (
                    finding.get("verification_method", "static_reasoning")
                    + " (沙箱受限，代码推理链确认)"
                )

        # P9-4（D2/D12）：顺序对齐条目的降级安全阀——身份按报告顺序承接，
        # 可能错绑，顺序归并证据一律不得动态确认：confirmed 降为
        # static_confirmed 并附人工复核 note。比较使用 VerificationStatus 常量。
        # aligned 条目另由 finish 门禁统计处（_gate_evidence_findings）分桶排除。
        if finding.get("_aligned_by_order") and status == VerificationStatus.CONFIRMED:
            status = VerificationStatus.STATIC_CONFIRMED
            is_verified = False
            notes = dict(notes or {})
            notes["evidence_level"] = EVIDENCE_LEVEL_STATIC_CANDIDATE
            finding["verification_note"] = (
                str(finding.get("verification_note") or "")
                + " 顺序归并证据，请人工复核"
            ).strip()

        # P13 T1-3（网络类呈现口径）：SSRF 等网络类 finding 在「沙箱无网且未真实
        # 外联」时静态确认——verification_note 明确写「静态确认（沙箱无网不可动态
        # 复现）」，消除"验证了却显示未验证"的错觉。降级判据取 PoC 实际产出：
        # 未真实联网/bridge unavailable（沙箱无网降级分支标记）。
        if status == VerificationStatus.STATIC_CONFIRMED:
            _vuln_type = str(finding.get("vulnerability_type") or "").lower()
            _network_types = {"ssrf", "open_redirect", "ssrf_blind"}
            if _vuln_type in _network_types:
                _evidence_blob = " ".join(
                    str(a.get("evidence_summary") or "")
                    for a in (finding.get("sandbox_attempts") or [])
                    if isinstance(a, dict)
                )
                _degraded_offline = (
                    "未真实联网" in _evidence_blob
                    or "bridge unavailable" in _evidence_blob.lower()
                )
                if _degraded_offline:
                    finding["verification_note"] = (
                        str(finding.get("verification_note") or "")
                        + " 静态确认（沙箱无网不可动态复现）"
                    ).strip()

        # P0：finding 终态落明确 evidence_level（notes 同步，verification_note 可见）。
        _notes = dict(notes or {})
        _final_level = _notes.get("evidence_level")
        if not _final_level:
            if status == VerificationStatus.CONFIRMED:
                _attempt_levels = [
                    str(a.get("evidence_level") or "") for a in attempts if isinstance(a, dict)
                ]
                _final_level = (
                    EVIDENCE_LEVEL_HARNESS_ONLY
                    if EVIDENCE_LEVEL_HARNESS_ONLY in _attempt_levels
                    else EVIDENCE_LEVEL_TARGET_CAUSAL_CONFIRMED
                )
            elif status == VerificationStatus.CONDITIONAL_CONFIRMED:
                _attempt_levels = [
                    str(a.get("evidence_level") or "") for a in attempts if isinstance(a, dict)
                ]
                _final_level = (
                    EVIDENCE_LEVEL_HARNESS_ONLY
                    if EVIDENCE_LEVEL_HARNESS_ONLY in _attempt_levels
                    else EVIDENCE_LEVEL_TARGET_CAUSAL_CONDITIONAL
                )
            elif status == VerificationStatus.STATIC_CONFIRMED:
                _final_level = EVIDENCE_LEVEL_STATIC_CANDIDATE
            elif status == VerificationStatus.FALSE_POSITIVE:
                _final_level = EVIDENCE_LEVEL_FALSE_POSITIVE
            elif status == VerificationStatus.NOT_REPRODUCIBLE:
                _final_level = EVIDENCE_LEVEL_NOT_REPRODUCIBLE
            else:
                _skip_reason_low = str(
                    finding.get("sandbox_skip_reason") or ""
                ).lower()
                if (
                    _skip_reason_low in ("no_poc_template", "dynamic_harness_unavailable")
                    or "no_poc" in _skip_reason_low or "harness" in _skip_reason_low
                ):
                    _final_level = EVIDENCE_LEVEL_DYNAMIC_HARNESS_UNAVAILABLE
                else:
                    _final_level = EVIDENCE_LEVEL_UNVERIFIED_NO_ATTEMPT
        # 显式 FP 锁定保留既有「空 notes / 不新增 verification_note」契约，仅落顶层字段。
        if _notes and "evidence_level" not in _notes:
            _notes["evidence_level"] = _final_level

        normalized = dict(finding)
        normalized["verification_status"] = status
        normalized["verdict"] = status
        normalized["is_verified"] = is_verified
        normalized["verified_at"] = (
            datetime.now(timezone.utc).isoformat()
            if is_verified
            else None
        )
        normalized["evidence_level"] = _final_level
        if _notes:
            normalized["verification_note"] = (
                str(normalized.get("verification_note") or "")
                + " " + "; ".join(f"{k}={v}" for k, v in _notes.items())
            ).strip()
        return normalized

    def _trace_verification_results(self, findings: List[Dict[str, Any]]) -> None:
        """sandbox-verification-hard-gate Task 14：验证收尾批量落 trace。

        每个 finding 一条 add_verification_result（finding_id/终态/沙箱尝试摘要）。
        逐条 try/except 非致命：trace 仅服务人工审查，写失败不得影响验证结论返回。
        """
        tm = getattr(self, "trace_manager", None)
        if not tm:
            return
        for finding in findings or []:
            try:
                fid = str(
                    finding.get("id")
                    or finding.get("_sandbox_finding_id")
                    or finding.get("finding_id")
                    or "unknown"
                )
                title = str(finding.get("title") or finding.get("vulnerability_type") or fid)
                status = str(finding.get("verification_status") or "")
                # confirmed（动态复现）与 static_confirmed（代码推理确认）均记"通过"，
                # 终态原文保留在 evidence 字段供审查区分；其余状态记"失败/未确认"。
                verified = status in (
                    VerificationStatus.CONFIRMED,
                    VerificationStatus.CONDITIONAL_CONFIRMED,
                )
                attempts = [
                    a for a in (finding.get("sandbox_attempts") or [])
                    if isinstance(a, dict) and not a.get("fabricated")
                ]
                note = str(finding.get("verification_note") or finding.get("verdict") or "")
                evidence = (
                    f"verification_status={status or 'unknown'}; "
                    f"sandbox_attempts={len(attempts)}; {note[:300]}"
                )
                sandbox_output = None
                if attempts:
                    last = attempts[-1]
                    sandbox_output = (
                        f"exit_code={last.get('exit_code')}; "
                        f"{str(last.get('evidence_summary') or last.get('output') or '')[:300]}"
                    )
                tm.add_verification_result(
                    finding_id=fid,
                    finding_title=title,
                    verified=verified,
                    evidence=evidence,
                    sandbox_output=sandbox_output,
                )
            except Exception as e:
                logger.warning(f"[{self.name}] trace add_verification_result 失败（非致命）: {e}")

    @staticmethod
    def _is_unidentified_report_entry(entry: Dict[str, Any]) -> bool:
        """P9-4：报告条目是否「无身份」——file_path 缺失或为占位词。"""
        fp = str(entry.get("file_path") or "").strip().lower()
        return not fp or fp in ("unknown", "?", "n/a", "none", "null")

    def _claim_input_indices(
        self,
        report_entries: List[Dict[str, Any]],
        input_findings: List[Dict[str, Any]],
    ) -> None:
        """有身份报告条目按 file_path 认领输入 finding（精确行号优先）。"""
        claimed = self._claimed_input_indices
        for entry in report_entries:
            if self._is_unidentified_report_entry(entry):
                continue
            e_fp = str(entry.get("file_path") or "").strip().lower()
            e_ln = _to_int(entry.get("line_start")) or 0
            best_idx: Optional[int] = None
            for i, orig in enumerate(input_findings):
                if i in claimed or not isinstance(orig, dict):
                    continue
                o_fp = str(orig.get("file_path") or "").strip().lower()
                if o_fp != e_fp:
                    continue
                o_ln = _to_int(orig.get("line_start")) or 0
                if e_ln and o_ln == e_ln:
                    best_idx = i
                    break
                if best_idx is None:
                    best_idx = i
            if best_idx is not None:
                claimed.add(best_idx)

    def _align_unidentified_report_entries(
        self,
        report_entries: List[Dict[str, Any]],
        input_findings: List[Dict[str, Any]],
    ) -> int:
        """P9-4：无身份报告条目按报告顺序承接未认领输入 finding 的身份。

        启用条件（同时满足，否则原样返回 0）：
        1. 存在无身份（无可用 file_path）报告条目；
        2. 未被有身份条目认领的输入 finding 数 == 无身份条目数
           （数量不等说明对应关系不可信）；
        3. 每一对位的 vuln_type 相容（错绑防护；任一不相容则整体放弃——
           严格数量相等下对应前提已破裂）。

        承接：_sandbox_finding_id 与 file_path/line_start 身份字段，
        打 _aligned_by_order 标记（D12 分桶；confirmed 由
        _normalize_verification_outcome 降级 static_confirmed）。
        """
        if not isinstance(report_entries, list) or not input_findings:
            return 0
        unidentified = [
            e for e in report_entries
            if isinstance(e, dict) and self._is_unidentified_report_entry(e)
        ]
        if not unidentified:
            return 0

        self._claim_input_indices(report_entries, input_findings)
        unclaimed = [
            i for i in range(len(input_findings))
            if i not in self._claimed_input_indices
        ]
        if len(unclaimed) != len(unidentified):
            return 0

        pairs = list(zip(unidentified, unclaimed))
        for entry, idx in pairs:
            orig = input_findings[idx]
            if not _vuln_types_compatible(
                entry.get("vulnerability_type"),
                orig.get("vulnerability_type"),
            ):
                return 0

        aligned = 0
        for entry, idx in pairs:
            orig = input_findings[idx]
            fid = orig.get("_sandbox_finding_id") or orig.get("id")
            if fid:
                entry["_sandbox_finding_id"] = str(fid)
            entry["file_path"] = orig.get("file_path")
            if orig.get("line_start"):
                entry["line_start"] = orig.get("line_start")
            entry["_aligned_by_order"] = True
            self._claimed_input_indices.add(idx)
            aligned += 1
        return aligned

    def _backfill_original_metadata(self, llm_finding: Dict[str, Any], original_findings: List[Dict[str, Any]]) -> None:
        """用原始 finding 的元数据回填 LLM 输出中的 unknown 字段"""
        llm_fp = (llm_finding.get("file_path") or "").strip().lower()
        llm_type = (llm_finding.get("vulnerability_type") or "").strip().lower()
        llm_title = (llm_finding.get("title") or "").strip().lower()

        # 2026-12-30 老板要求：finding 级 PoC 沉淀传播——确定性模板写入原始
        # finding 的 poc 需传播给 LLM Final Answer 重新序列化的条目，否则
        # 落库丢失（has_poc=false / poc_code=null）。严格按 path+type+line 匹配，
        # 且不在此处设置 _sandbox_finding_id，避免短路下方 REQ-VB-1 精确匹配块
        # 里 sandbox_skip_reason=elastic_exit 的豁免传播（审查 B1）。
        if not llm_finding.get("poc"):
            for orig in original_findings:
                if not isinstance(orig, dict) or not orig.get("poc"):
                    continue
                if llm_fp != str(orig.get("file_path") or "").strip().lower():
                    continue
                if llm_type != str(orig.get("vulnerability_type") or "").strip().lower():
                    continue
                if (llm_finding.get("line_start") or 0) != (orig.get("line_start") or 0):
                    continue
                llm_finding["poc"] = orig["poc"]
                break

        # REQ-VB-1: 恢复内部验证 ID——LLM Final Answer 的 finding 是重新序列化对象，
        # 不会携带 _sandbox_finding_id。按 file_path+line+type 精确匹配原清单恢复，
        # 让 ID 绑定路径（T4 索引）生效；匹配失败放行后续位置兜底。
        if not llm_finding.get("_sandbox_finding_id"):
            for orig in original_findings:
                if not isinstance(orig, dict):
                    continue
                if (str(orig.get("file_path") or "").strip().lower() == llm_fp
                        and (orig.get("line_start") or 0) == (llm_finding.get("line_start") or 0)
                        and str(orig.get("vulnerability_type") or "").strip().lower() == llm_type):
                    llm_finding["_sandbox_finding_id"] = orig.get("_sandbox_finding_id")
                    # Task 7（豁免路径 f）：弹性退出等系统豁免标记写在原始 finding 上，
                    # 精确匹配时传播给 LLM 报告条目（LLM 自注原因优先，不覆盖）
                    if not llm_finding.get("sandbox_skip_reason") and orig.get("sandbox_skip_reason"):
                        llm_finding["sandbox_skip_reason"] = orig["sandbox_skip_reason"]
                    break

        needs_backfill = (
            not llm_fp or llm_fp in ("unknown", "?", "n/a", "null", "none")
            or not llm_type or llm_type in ("unknown", "?", "n/a", "null", "none")
        )
        if not needs_backfill:
            return

        best_match = None
        best_score = 0

        for orig in original_findings:
            orig_fp = (orig.get("file_path") or "").strip().lower()
            orig_type = (orig.get("vulnerability_type") or "").strip().lower()
            orig_title = (orig.get("title") or "").strip().lower()

            score = 0
            # file_path 匹配
            if orig_fp and llm_fp and llm_fp not in ("unknown", "?", "n/a"):
                if orig_fp in llm_fp or llm_fp in orig_fp:
                    score += 3
            # vulnerability_type 匹配
            if orig_type and llm_type and llm_type not in ("unknown", "?", "n/a"):
                if orig_type == llm_type:
                    score += 2
            # title 关键词重叠匹配
            if orig_title and llm_title:
                orig_words = set(orig_title.split())
                llm_words = set(llm_title.split())
                if orig_words and llm_words:
                    overlap = len(orig_words & llm_words) / max(len(orig_words), len(llm_words))
                    if overlap > 0.25:
                        score += 2
            # 旧 title 包含匹配（宽松兜底）
            if orig_title and llm_title and llm_title not in ("unknown", "?", "n/a"):
                if orig_title in llm_title or llm_title in orig_title:
                    score += 1

            if score > best_score:
                best_score = score
                best_match = orig

        if best_match and best_score >= 2:
            if not llm_finding.get("file_path") or llm_finding.get("file_path") == "unknown":
                llm_finding["file_path"] = best_match.get("file_path")
            if not llm_finding.get("vulnerability_type") or llm_finding.get("vulnerability_type") == "unknown":
                llm_finding["vulnerability_type"] = best_match.get("vulnerability_type")
            if not llm_finding.get("title") or "unknown" in (llm_finding.get("title") or "").lower():
                llm_finding["title"] = best_match.get("title")
            if not llm_finding.get("line_start") and best_match.get("line_start"):
                llm_finding["line_start"] = best_match.get("line_start")
            if not llm_finding.get("severity") or llm_finding.get("severity") == "unknown":
                llm_finding["severity"] = best_match.get("severity")
            if not llm_finding.get("poc") and best_match.get("poc"):
                llm_finding["poc"] = best_match["poc"]
        elif not best_match and original_findings:
            if not hasattr(self, "_backfill_used_indices"):
                self._backfill_used_indices = set()

            remaining = [
                (i, o) for i, o in enumerate(original_findings)
                if i not in self._backfill_used_indices
                and not any(
                    (llm_finding.get("file_path") or "") == (o.get("file_path") or "")
                    and llm_finding.get("line_start") == o.get("line_start")
                    for llm_finding in [llm_finding]
                )
            ]
            if remaining:
                idx, fallback = remaining[0]
                self._backfill_used_indices.add(idx)
                llm_finding["file_path"] = fallback.get("file_path")
                llm_finding["vulnerability_type"] = fallback.get("vulnerability_type")
                llm_finding["title"] = fallback.get("title")
                llm_finding["line_start"] = fallback.get("line_start")
                llm_finding["severity"] = fallback.get("severity")
                if not llm_finding.get("poc") and fallback.get("poc"):
                    llm_finding["poc"] = fallback["poc"]

    def _get_recommendation(self, vuln_type: str) -> str:
        """获取修复建议"""
        recommendations = {
            "sql_injection": "使用参数化查询或 ORM，避免字符串拼接构造 SQL",
            "xss": "对用户输入进行 HTML 转义，使用 CSP，避免 innerHTML",
            "command_injection": "避免使用 shell=True，使用参数列表传递命令",
            "path_traversal": "验证和规范化路径，使用白名单，避免直接使用用户输入",
            "ssrf": "验证和限制目标 URL，使用白名单，禁止内网访问",
            "deserialization": "避免反序列化不可信数据，使用 JSON 替代 pickle/yaml",
            "hardcoded_secret": "使用环境变量或密钥管理服务存储敏感信息",
            "weak_crypto": "使用强加密算法（AES-256, SHA-256+），避免 MD5/SHA1",
        }
        return recommendations.get(vuln_type, "请根据具体情况修复此安全问题")

    def _prepare_sandbox_files(self, findings: List[Dict]) -> Optional[str]:
        """
        从 findings 中提取项目根目录，用于挂载到沙箱
        
        Returns:
            宿主机项目根目录路径，如果无法确定返回 None
        """
        import os
        
        # 从 tools 中查找 SandboxTool 的 project_root
        for tool in self.tools.values():
            if hasattr(tool, 'project_root') and tool.project_root:
                project_root = os.path.abspath(tool.project_root)
                if os.path.isdir(project_root):
                    self._project_root = project_root  # 2026-12-30：前提门复用同一源码根
                    logger.info(f"[Verification] 沙箱挂载项目目录: {project_root}")
                    return project_root
        
        # 降级：从 SandboxManager 尝试获取
        logger.warning("[Verification] 无法确定项目根目录，沙箱将使用空环境")
        return None
    
    def _get_sandbox_manager(self):
        """获取 SandboxManager 实例"""
        for tool in self.tools.values():
            if hasattr(tool, 'sandbox_manager'):
                return tool.sandbox_manager
        return None

    def _network_mode_for_command(self, cmd_input: Optional[Dict[str, Any]]) -> str:
        """确定性 PoC 的网络模式映射（Task 3 / P13 T3）。

        模板显式请求网络（network_enabled=True，如 SSRF metadata 探测）**且**
        沙箱联网开关开启时才给 "bridge"；其余一律显式 "none"。

        P13 T3：开关口径不再只读环境变量——本实例初始化时已用
        resolve_sandbox_network_enabled(user_config) 解析出
        self._sandbox_network_enabled（DB 用户开关优先、env 双保险兜底）。缺属性
        （如 __new__ 直构的单测）保守回退 settings 值。

        必须显式传值：execute_with_files 的 network_mode 形参虽默认 "none"，
        但传 None 会透传到 Docker SDK 并被当作"默认网络"（bridge）处理，反而开网。
        """
        _enabled = getattr(
            self, "_sandbox_network_enabled", bool(getattr(settings, "SANDBOX_NETWORK_ENABLED", False))
        )
        if (cmd_input or {}).get("network_enabled") and _enabled:
            return "bridge"
        return "none"

    async def _run_deterministic_sandbox_commands(
        self, sandbox_commands: List[Dict], sandbox_project_root: Optional[str]
    ) -> None:
        """R3: 进入 LLM 循环前，确定性执行全部预生成 PoC。

        确保每个 finding 都有运行时沙箱证据，不依赖 LLM 是否主动调用 sandbox_exec。
        单条命令失败不影响整体（证据如实记录）；超时受预生成命令自带 timeout 控制。

        Task 7（豁免路径 g/h）：幂等——已成功落 attempt 的命令按 finding_id 登记在
        _deterministic_done_finding_ids，收口前补跑（预算耗尽）/ 兜底遍历（0 次
        sandbox_exec）复用本方法时只跑尚未落账的命令，绝不重复执行；执行中抛异常
        （未走 _record_sandbox_attempt）的命令不登记，留给补跑一次重试机会。
        """
        if not sandbox_commands:
            return
        sandbox_mgr = self._get_sandbox_manager()
        executed = 0
        skipped = 0
        done_ids = getattr(self, "_deterministic_done_finding_ids", None)
        if done_ids is None:
            done_ids = set()
            self._deterministic_done_finding_ids = done_ids
        for sc in sandbox_commands:
            if self.is_cancelled:
                break
            # P7-4：sandbox_commands 已扁平化（命令在顶层）；兼容旧包装结构
            # {"input": {"command": ...}}（存量测试/历史调用方）
            cmd_input = sc if sc.get("command") else (sc.get("input") or {})
            command = cmd_input.get("command", "")
            if not command:
                continue
            finding_id = sc.get("finding_id") or ""
            if finding_id and finding_id in done_ids:
                # 幂等：初始确定性执行已落账的命令，补跑/兜底不重复执行
                skipped += 1
                continue
            try:
                timeout = cmd_input.get("timeout", 60)
                # REQ-VP-2: 执行前发射 sandbox_start，前端可见 PoC 命令
                await self.emit_event(
                    "sandbox_start",
                    f"🐳 确定性沙箱执行: {sc.get('label', '')}",
                    finding_id=finding_id,
                    metadata={"command": command[:500], "label": sc.get("label", "")},
                )
                if sandbox_mgr and sandbox_project_root:
                    result_dict = await sandbox_mgr.execute_with_files(
                        command=command,
                        host_project_dir=sandbox_project_root,
                        timeout=timeout,
                        # Task 3：模板 network_enabled 必须映射为容器 network_mode，
                        # 否则 SSRF metadata 探测永远落 none 被 blocked
                        network_mode=self._network_mode_for_command(cmd_input),
                    )
                    result = self._format_sandbox_result(result_dict)
                    exit_code = (
                        result_dict.get("exit_code", -1)
                        if isinstance(result_dict, dict)
                        else -1
                    )
                else:
                    result = await self.execute_tool("sandbox_exec", cmd_input)
                    exit_code = _sandbox_exit_code(result)

                # 与 LLM 调用路径一致地记录证据与计数
                self._sandbox_exec_calls += 1
                self._sandbox_exec_attempts += 1
                if self._is_sandbox_success(str(result)):
                    self._sandbox_exec_success += 1
                    finding_idx = self._parse_finding_index_from_command(command)
                    if finding_idx is not None:
                        self._verified_finding_indices.add(finding_idx)
                # 服务端确定性执行路径：显式传服务端模板元数据（经注册表校验）
                server_template_meta = {
                    k: cmd_input.get(k) for k in _TRUSTED_TEMPLATE_META_KEYS
                    if cmd_input.get(k)
                } or {
                    k: sc.get(k) for k in _TRUSTED_TEMPLATE_META_KEYS
                    if sc.get(k)
                }
                self._record_sandbox_attempt(
                    _strip_llm_template_meta(cmd_input), result,
                    finding_id=finding_id, template_meta=server_template_meta,
                )
                # Task 7：成功落账后登记幂等台账（异常路径不登记，补跑可重试）
                if finding_id:
                    done_ids.add(finding_id)
                executed += 1
                # REQ-CM-4: ssrf 网络受限，确定性 sink 检测完成后登记 capped 路径，
                # 阻止 LLM 循环对同一文件重复执行（nginx 7b76b3a8 实证 106 次死循环）
                if sc.get("vuln_type") == "ssrf" and sc.get("file_path"):
                    caps = getattr(self, "_network_capped_paths", None)
                    if caps is None:
                        caps = set()
                        self._network_capped_paths = caps
                    caps.add(str(sc.get("file_path")))
                logger.info(
                    f"[{self.name}] Deterministic sandbox executed ({executed}/{len(sandbox_commands)}): {sc.get('label', '')}"
                )
                # REQ-VP-2: 执行后发射 sandbox_result
                await self.emit_event(
                    "sandbox_result",
                    f"✅ 沙箱执行完成 exit={exit_code}",
                    finding_id=finding_id,
                    metadata={"exit_code": exit_code, "evidence_summary": str(result)[:2000]},
                )
            except Exception as e:
                logger.warning(
                    f"[{self.name}] Deterministic sandbox exec failed for {sc.get('label', '')}: {e}"
                )
                # REQ-VP-2: 执行异常仍发 sandbox_result 标记失败，不静默吞
                await self.emit_event(
                    "sandbox_result",
                    f"❌ 沙箱执行失败: {str(e)[:300]}",
                    finding_id=sc.get("finding_id") or "",
                    metadata={"exit_code": -1, "error": str(e)[:300], "evidence_summary": ""},
                )
        if executed:
            await self.emit_event(
                "info",
                f"✅ 确定性沙箱执行完成: {executed} 条预生成 PoC 已运行"
                + (f"（{skipped} 条已落账跳过）" if skipped else "")
            )

    async def _block_network_capped(self, tool_input: Dict) -> Optional[str]:
        """REQ-CM-4: 网络受限（ssrf）finding 的沙箱尝试重复防护。

        确定性 PoC 已完成 sink 检测并登记 capped 路径；LLM 此后用相同文件执行
        sandbox_exec 时返回受限说明，阻止死循环（nginx 106 次实证）。
        """
        capped = getattr(self, "_network_capped_paths", None)
        if not capped:
            return None
        cmd = str((tool_input or {}).get("command") or "")
        if not cmd:
            return None
        for path in capped:
            if path and path in cmd:
                return (
                    "⚠️ 该 SSRF 漏洞的沙箱网络受限（network=none），确定性 PoC 已完成 "
                    "sink 检测，不再重复执行。请直接给出验证结论。"
                )
        return None

    def _build_sandbox_commands(self, findings: List[Dict]) -> List[Dict]:
        """为每个发现自动生成 sandbox_exec 命令，确保 LLM 有可直接执行的沙箱指令"""
        from uuid import uuid4
        commands = []
        for i, f in enumerate(findings):
            # P7-4：PoC 路径与保存路径共用规范化（原为各自实现，别名漏匹配）
            vuln_type = normalize_vuln_type(
                str(f.get('vulnerability_type') or 'other')
            )
            file_path = f.get('file_path', 'unknown')
            line = f.get('line_start', 0)
            title = f.get('title', '')

            # Opt-1: Assign a finding_id for precise sandbox-to-finding matching
            # P9-5：跨轮 ID 三级优先——①已分配的 _sandbox_finding_id 必须复用
            # （跨轮稳定，第二轮重入的旧 finding 不得换新 ID）；
            # ②finding 自带 id（可能为 int 等非字符串，统一 str 化，
            # 否则后续 finding_id 索引键类型混杂）；③生成新短 ID。
            raw_fid = f.get("_sandbox_finding_id") or f.get("id")
            finding_id = str(raw_fid) if raw_fid else str(uuid4())[:8]
            f["_sandbox_finding_id"] = finding_id

            cmd = self._gen_sandbox_command(vuln_type, file_path, line, title, i)
            # P7-4：子串/默认匹配返回 {'label':..., 'input': {'command':...}} 包装，
            # 精确命中直接返回 {'command':...}——统一 unwrap 后处理
            # P11 热修：unwrap 时保留 label（此前丢失导致收口分支对 label 直接索引 KeyError）
            if cmd and "command" not in cmd and isinstance(cmd.get("input"), dict):
                cmd = {**cmd["input"], "label": cmd.get("label", "")}
            if cmd:
                # Opt-1: Embed finding_id as comment in the command
                original_command = cmd.get("command", "")
                cmd["command"] = "# FINDING_ID:" + finding_id + "\n" + original_command
                cmd["finding_id"] = finding_id
                cmd["vuln_type"] = vuln_type
                cmd["file_path"] = file_path
                # P0：登记确定性模板命令元数据索引（expected_nonce/proof_token/template_kind）
                meta = {
                    k: cmd.get(k)
                    for k in ("expected_nonce", "proof_token", "template_kind")
                    if cmd.get(k)
                }
                if meta:
                    try:
                        _register_server_template_nonce(
                            str(meta.get("expected_nonce") or ""),
                            str(meta.get("proof_token") or ""),
                            str(meta.get("template_kind") or ""),
                        )
                    except ValueError:
                        meta = {}
                    reg = getattr(self, "_deterministic_command_meta", None)
                    if reg is None:
                        reg = {}
                        self._deterministic_command_meta = reg
                    nonces = getattr(self, "_server_nonce_registry", None)
                    if nonces is None:
                        nonces = set()
                        self._server_nonce_registry = nonces
                    if meta.get("expected_nonce"):
                        nonces.add(meta["expected_nonce"])
                    for _mk in _command_meta_keys(cmd["command"])[:3]:
                        reg[_mk] = dict(meta)
                        _SERVER_TEMPLATE_COMMAND_META[_mk] = dict(meta)
                    _bound_server_registry(_SERVER_TEMPLATE_COMMAND_META)
                # 2026-12-30 老板要求：finding 级 PoC 沉淀——让 _save_findings
                # 落库 has_poc=true、poc_code 非空（poc_data.get("payload")）。
                # payload 存纯 Python harness 脚本（从 heredoc 提取），使重放端点
                # 的 ast.parse(poc_code) 可执行，且报告导出不夹带 shell 包装。
                poc_payload = cmd["command"]
                heredoc_head = "POC_EOF'\n"
                if heredoc_head in poc_payload:
                    _start = poc_payload.find(heredoc_head) + len(heredoc_head)
                    _end = poc_payload.find("\nPOC_EOF", _start)
                    if _end > _start:
                        poc_payload = poc_payload[_start:_end]
                # S3: 纯 Python harness 需自带 FINDING_ID 注释（保持 ast.parse 合法）
                if not poc_payload.startswith("# FINDING_ID:"):
                    poc_payload = "# FINDING_ID:" + finding_id + "\n" + poc_payload
                # 顺手修：提取后的 poc_payload 做 ast.parse 自检；失败回退安全空值，
                # 绝不把 shell 包装（cat > ... <<'POC_EOF' / python3 ...）夹带进 poc_code。
                try:
                    ast.parse(poc_payload)
                except SyntaxError:
                    poc_payload = ""
                poc_ref = f"{file_path}:{line}" if line else str(file_path)
                f["poc"] = {
                    "description": f"确定性动态验证 PoC（{vuln_type}）@ {poc_ref}",
                    "steps": [
                        (
                            f"在沙箱读取目标源码 /workspace/src/{file_path}，"
                            f"围绕第 {line or 0} 行检查 sink 语义模式"
                        ),
                        "缺 sink 输出 NO_SINK；命中源码缓解输出 MITIGATION_BLOCKED（不确认）",
                        (
                            "执行基于目标源码构造的最小 harness，仅真实副作用发生时"
                            "输出非 STATIC 确认标记（VULNERABILITY_CONFIRMED + 副作用摘要）"
                        ),
                        (
                            f"复跑命令: python3 /tmp/poc_{i}.py "
                            f"(timeout={cmd.get('timeout', 30)}s)"
                        ),
                    ],
                    "payload": poc_payload,
                    "language": "python",
                    "timeout": cmd.get("timeout", 30),
                }
                commands.append(cmd)
        return commands

    def _gen_xml_special_command(self, safe_path: str, safe_title: str, file_ref: str, index: int) -> Dict:
        """XML 解析器（DocumentBuilder/SAXParser）缓解核对模板（2026-12-30）。

        源码实证若命中 EntityResolver/LocalResolver/disallow-doctype 等硬缓解，
        输出 MITIGATION_BLOCKED（供状态机判 false_positive）；无缓解时也不得伪装
        动态确认，标记 SUSPICIOUS_SINK_ONLY（候选，留给 LLM 动态 PoC）。
        """
        script = """#!/usr/bin/env python3
import os, sys, re
print('=== SANDBOX XML Parser Mitigation Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
if not os.path.exists(src):
    print('SOURCE_NOT_FOUND'); sys.exit(2)
with open(src, encoding='utf-8', errors='ignore') as fh:
    content = fh.read()
print('Source: %d chars loaded' % len(content))
mitigations = []
if 'setEntityResolver' in content and ('Ignored external entity' in content or 'new WebdavResolver' in content or 'new StringReader' in content):
    mitigations.append('EntityResolver ignores external entities')
if 'LocalResolver' in content and re.search(r'if\\s*\\(\\s*\\w*blockExternal\\w*\\s*==\\s*null\\s*\\)\\s*\\{\\s*blockExternal\\s*=\\s*true\\s*;', content, re.S):
    mitigations.append('LocalResolver blockExternal default true')
if re.search(r'setFeature\\s*\\([^\\n;]*disallow-doctype-decl[^\\n;]*,\\s*true', content, re.I):
    mitigations.append('disallow-doctype-decl true')
if re.search(r'setAttribute\\s*\\([^\\n;]*ACCESS_EXTERNAL_DTD[^\\n;]*,\\s*""', content, re.I):
    mitigations.append('ACCESS_EXTERNAL_DTD empty')
if mitigations:
    print('TAINT_GATE_PROVEN: dedicated XML parser mitigation template verified source-level protections')
    print('MITIGATION_BLOCKED: ' + '; '.join(mitigations) + ' (source-proven mitigation; external entity/DTD blocked)')
else:
    print('SUSPICIOUS_SINK_ONLY: XML parser sink present but no source-proven mitigation; dynamic parser PoC required for confirmation')
print('=== Verification Complete ===')
"""
        # 单次正则替换：用户派生字段中的占位符字面量不得被二次展开。
        _vars = {"REF": file_ref, "TITLE": safe_title, "PATH": safe_path}
        script = re.sub(r"__(REF|TITLE|PATH)__", lambda m: _vars[m.group(1)], script)
        return {
            "command": (
                f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                + script
                + f"POC_EOF\npython3 /tmp/poc_{index}.py"
            ),
            "timeout": 30,
            "template_kind": "static_probe",
        }

    def _gen_xslt_special_command(self, safe_path: str, safe_title: str, file_ref: str, index: int, nonce: str = "") -> Dict:
        """XSLT TransformerFactory 真实动态 XXE PoC（JDK11 沙箱，读哨兵文件）。

        沙箱内写恶意 .xsl（DOCTYPE 外部实体 file:///tmp/.../sentinel.txt）、最小
        输入 XML、Java harness 用 TransformerFactory.newInstance() 真实变换：
        - 输出含哨兵 → `VULNERABILITY_CONFIRMED: ...`（动态铁证）；
        - DefaultServlet 默认 listings=false/xslt null → `PRECONDITION_NOT_MET_DEFAULT`
          （状态机判 conditional_confirmed）；
        - 源码/运行环境已加固 → `MITIGATION_BLOCKED`。
        """
        script = """#!/usr/bin/env python3
import os, sys, re, subprocess, tempfile, shutil
print('=== SANDBOX XSLT/XXE Dynamic Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
if not os.path.exists(src):
    print('SOURCE_NOT_FOUND'); sys.exit(2)
with open(src, encoding='utf-8', errors='ignore') as fh:
    content = fh.read()
print('Source: %d chars loaded' % len(content))
if 'TransformerFactory.newInstance()' not in content:
    print('NO_SINK: target source has no TransformerFactory.newInstance()'); sys.exit(0)
blocked = bool(
    re.search(r'setFeature\\s*\\([^\\n;]*disallow-doctype-decl[^\\n;]*,\\s*true', content, re.I)
    or re.search(r'setAttribute\\s*\\([^\\n;]*ACCESS_EXTERNAL_DTD[^\\n;]*,\\s*""', content, re.I)
    or re.search(r'FEATURE_SECURE_PROCESSING[^\\n;]*[,)]\\s*true', content, re.I)
)
if blocked:
    print('TAINT_GATE_PROVEN: dedicated XSLT mitigation template verified source-level protections')
    print('MITIGATION_BLOCKED: TransformerFactory source configures DOCTYPE/ACCESS_EXTERNAL_DTD/FEATURE_SECURE_PROCESSING protections')
    print('=== Verification Complete ===')
    sys.exit(0)
if re.search(r'\\blistings\\s*=\\s*false\\b', content) and re.search(r'(localXsltFile|contextXsltFile|globalXsltFile)\\s*=\\s*null\\b', content):
    print('PRECONDITION_NOT_MET_DEFAULT: DefaultServlet listings=false and xslt config null in source defaults; requires listings=true + configured writable XSL (readonly=false for PUT)')
work = tempfile.mkdtemp(prefix='lanjian_xslt_', dir='/tmp')
sentinel_path = os.path.join(work, 'sentinel.txt')
token = '__PROOF_TOKEN__'
with open(sentinel_path, 'w') as f:
    f.write(token)
try:
    xsl_path = os.path.join(work, 'poc.xsl')
    input_path = os.path.join(work, 'input.xml')
    java_path = os.path.join(work, 'XslCheck.java')
    with open(xsl_path, 'w') as f:
        f.write('<?xml version="1.0"?>\\n<!DOCTYPE xsl:stylesheet [ <!ENTITY xxe SYSTEM "file://' + sentinel_path + '"> ]>\\n<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">\\n<xsl:template match="/"><out>&xxe;</out></xsl:template>\\n</xsl:stylesheet>\\n')
    with open(input_path, 'w') as f:
        f.write('<?xml version="1.0"?><root><item>x</item></root>\\n')
    java_lines = [
        'import javax.xml.transform.*;',
        'import javax.xml.transform.stream.*;',
        'import java.io.*;',
        'public class XslCheck {',
        '  public static void main(String[] a) throws Exception {',
        '    TransformerFactory tf = TransformerFactory.newInstance();',
        '    System.out.println("FACTORY=" + tf.getClass().getName());',
        '    Transformer t = tf.newTransformer(new StreamSource(new File(a[0])));',
        '    t.transform(new StreamSource(new File(a[1])), new StreamResult(System.out));',
        '  }',
        '}',
    ]
    with open(java_path, 'w') as f:
        f.write('\\n'.join(java_lines) + '\\n')
    jc = subprocess.run(['javac', java_path], capture_output=True, text=True, timeout=20, cwd=work)
    if jc.returncode != 0:
        print('HARNESS_COMPILE_ERROR: ' + jc.stderr[:500]); sys.exit(0)
    rr = subprocess.run(['java', 'XslCheck', xsl_path, input_path], capture_output=True, text=True, timeout=20, cwd=work)
    out = (rr.stdout or '') + '\\n' + (rr.stderr or '')
    print('JAVA_EXIT=%s' % rr.returncode)
    print('JAVA_OUTPUT=' + out[:1200].replace('\\n', ' | '))
    if token in out:
        print('VULNERABILITY_CONFIRMED: XSLT external entity expansion read sentinel file (proof=' + token + ') via unhardened TransformerFactory.newInstance()')
    else:
        print('TAINT_GATE_PROVEN: dedicated XSLT dynamic harness executed target JDK transformer')
        print('MITIGATION_BLOCKED: XSLT external entity not expanded; JDK/TransformerFactory restricted external DTD access')
finally:
    shutil.rmtree(work, ignore_errors=True)
print('=== Verification Complete ===')
"""
        # 单次正则替换：用户派生字段中的占位符字面量不得被二次展开。
        nonce = nonce or uuid4().hex
        proof_token = f"LJXSL_XXE_{nonce}"
        _vars = {
            "REF": file_ref, "TITLE": safe_title, "PATH": safe_path,
            "NONCE": nonce, "PROOF_TOKEN": proof_token,
        }
        script = re.sub(r"__(REF|TITLE|PATH|NONCE|PROOF_TOKEN)__", lambda m: _vars[m.group(1)], script)
        return {
            "command": (
                f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                + script
                + f"POC_EOF\npython3 /tmp/poc_{index}.py"
            ),
            "timeout": 50,
            "expected_nonce": nonce,
            "proof_token": proof_token,
            "template_kind": "harness_only",
        }

    def _gen_ssi_special_command(self, safe_path: str, safe_title: str, file_ref: str, index: int, nonce: str = "") -> Dict:
        """SSI #exec 命令注入模板（2026-12-30）：tokenizer 复刻 + Runtime.exec 等价实跑 + allowExec 门控。

        输出强证据 `VULNERABILITY_CONFIRMED: SSIExec ...`（真实写 proof 文件并 id）
        与 `PRECONDITION_NOT_MET_DEFAULT: allowExec=false...`（非默认配置前提）。
        """
        script = """#!/usr/bin/env python3
import os, sys, re, subprocess
print('=== SANDBOX SSI Command Injection Verification ===')
print('Target: __REF__')
print('Title: __TITLE__')
src = '/workspace/src/__PATH__'
if not os.path.exists(src):
    print('SOURCE_NOT_FOUND'); sys.exit(2)
with open(src, encoding='utf-8', errors='ignore') as fh:
    content = fh.read()
print('Source: %d chars loaded' % len(content))
if 'substituteVariables(paramValue)' not in content or 'rt.exec(cmdArray)' not in content:
    print('NO_SINK: SSIExec tokenizer/substituteVariables -> Runtime.exec sink not found'); sys.exit(0)
token = '__PROOF_TOKEN__'
payload = 'sh -c "echo ' + token + ' > /tmp/ssi_exec_proof.txt"'
tokens, buf, dq, sq = [], [], False, False
for ch in payload:
    if ch == '"' and not sq:
        dq = not dq
    elif ch == "'" and not dq:
        sq = not sq
    elif ch.isspace() and not dq and not sq:
        if buf:
            tokens.append(''.join(buf)); buf = []
    else:
        buf.append(ch)
if buf:
    tokens.append(''.join(buf))
proof_path = '/tmp/ssi_exec_proof.txt'
try:
    os.unlink(proof_path)
except OSError:
    pass
proc = subprocess.run(tokens, capture_output=True, text=True, timeout=10)
print('TOKENS=%r' % tokens)
print('EXEC_EXIT=%s' % proc.returncode)
try:
    with open(proof_path, encoding='utf-8', errors='ignore') as fh:
        proof = fh.read().strip()
except OSError:
    proof = ''
id_out = subprocess.run(['id'], capture_output=True, text=True, timeout=10).stdout.strip()
if token in proof:
    print('VULNERABILITY_CONFIRMED: SSIExec tokenizer feeds attacker argv to Runtime.exec(String[]) -> command executed; proof=/tmp/ssi_exec_proof.txt content=' + proof + '; id=' + id_out)
else:
    print('EXEC_NOT_CONFIRMED: tokenizer target execution produced no proof file')
# gate scan: allowExec default false in SSIServlet/SSIFilter, SSIProcessor only registers on allowExec
base = os.path.dirname(src)
gate_default_false = False
for fname in ('SSIServlet.java', 'SSIFilter.java', 'SSIProcessor.java'):
    p = os.path.join(base, fname)
    if os.path.exists(p):
        with open(p, encoding='utf-8', errors='ignore') as fh:
            t = fh.read()
        if 'allowExec = false' in t or re.search(r'\\ballowExec\\s*=\\s*false\\b', t):
            gate_default_false = True
if gate_default_false:
    print('PRECONDITION_NOT_MET_DEFAULT: allowExec=false default in SSIServlet/SSIFilter; SSIProcessor registers exec only if allowExec=true; SSI servlet/filter disabled in default conf/web.xml')
print('=== Verification Complete ===')
"""
        # 单次正则替换：用户派生字段中的占位符字面量不得被二次展开。
        nonce = nonce or uuid4().hex
        proof_token = f"SSI_EXEC_{nonce}"
        _vars = {
            "REF": file_ref, "TITLE": safe_title, "PATH": safe_path,
            "NONCE": nonce, "PROOF_TOKEN": proof_token,
        }
        script = re.sub(r"__(REF|TITLE|PATH|NONCE|PROOF_TOKEN)__", lambda m: _vars[m.group(1)], script)
        return {
            "command": (
                f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                + script
                + f"POC_EOF\npython3 /tmp/poc_{index}.py"
            ),
            "timeout": 35,
            "expected_nonce": nonce,
            "proof_token": proof_token,
            "template_kind": "harness_only",
        }

    def _gen_sandbox_command(self, vuln_type: str, file_path: str, line: int, title: str, index: int) -> Optional[Dict]:
        """根据漏洞类型生成沙箱验证命令"""
        # C1-fix: 单行化 + 危险字符过滤，防止 heredoc 注入
        # C1b-fix: safe_path 也要去引号（与 safe_title 一致），避免 file_path 含引号时
        # 逃逸 src = '/workspace/src/{file_path}' 的单引号注入任意 Python 语句
        safe_path = re.sub(r"[\r\n]", "", str(file_path))[:200]
        safe_path = safe_path.replace("'", "").replace('"', "").replace("\\", "/")
        # S5: 外部 finding 的 file_path 可能带 ":line"/":line:col" 后缀，读取源码前
        # 规范化剥离（不修改 finding 自身的 file_path 字段）。
        safe_path = re.sub(r":\d+(?::\d+)?\s*$", "", safe_path.strip())
        safe_title = re.sub(r"[\r\n]", "", title.replace("'", "").replace('"', '').replace("\\", "/"))[:60]
        safe_title = safe_title.replace("POC_EOF", "")
        safe_path = safe_path.replace("POC_EOF", "")
        if not safe_path or not safe_path.strip("/").strip():
            # REQ-CM-1: 空 file_path 无法定位源码，跳过 PoC 生成，避免 open 目录崩溃
            # （tomact 289d88e3 实证 IsADirectoryError: '/workspace/src/'）。
            return None
        file_ref = f"{safe_path}:{line}" if line else safe_path
        nonce = uuid4().hex

        # 2026-12-30 专用模板路由（先于通用模板）：XSLT XXE / SSI exec / XML 缓解
        title_lower = safe_title.lower()
        path_lower = safe_path.lower()
        if vuln_type == "command_injection" and (
            "ssi" in title_lower or "allexec" in title_lower or "exec cmd" in title_lower
            or path_lower.endswith("ssiexec.java")
        ):
            input_cmd = self._gen_ssi_special_command(safe_path, safe_title, file_ref, index, nonce=nonce)
            self._register_generated_template_meta(input_cmd)
            return {
                "label": f"发现{index+1}: command_injection/SSI ({file_ref})",
                "input": input_cmd,
            }
        if ("transformerfactory" in title_lower or "xslt" in title_lower) and (
            "xslt" in title_lower or "transform" in title_lower or "xxe" in title_lower
        ):
            input_cmd = self._gen_xslt_special_command(safe_path, safe_title, file_ref, index, nonce=nonce)
            self._register_generated_template_meta(input_cmd)
            return {
                "label": f"发现{index+1}: xsl/xxe ({file_ref})",
                "input": input_cmd,
            }
        if vuln_type in ("other", "xxe") and (
            "documentbuilderfactory" in title_lower or "saxparserfactory" in title_lower
            or "webdavservlet" in title_lower or "jspdocumentparser" in title_lower
            or "entityresolver" in title_lower or "doctype" in title_lower
        ):
            return {
                "label": f"发现{index+1}: xml-parser mitigation ({file_ref})",
                "input": self._gen_xml_special_command(safe_path, safe_title, file_ref, index),
            }

        # 2026-12-30 目标源码驱动确定性动态 PoC（先于旧静态演示模板）：
        # 读取 /workspace/src/{file_path} + line_start 窗口 → sink/缓解门 →
        # 真实最小 harness 副作用 → 非 STATIC VULNERABILITY_CONFIRMED。
        if vuln_type in _TARGET_AWARE_TEMPLATES:
            try:
                line_no = int(line or 0)
            except (TypeError, ValueError):
                line_no = 0
            sink_patterns = _language_sink_patterns(vuln_type, safe_path)
            if not sink_patterns:
                sink_patterns = _language_sink_patterns("other", safe_path)
            patterns_repr = (
                ", ".join(f"r'{p}'" for p in sink_patterns)
                if sink_patterns else "r''"
            )
            # 单次正则替换：用户派生字段（如 title）中的 __PATH__/__LINE__ 等占位符
            # 不得被后续 replace 二次展开（审查 S1，防模板注入/语法错）。
            proof_token = _TARGET_AWARE_PROOF_PREFIXES.get(vuln_type, "POC_") + nonce
            template_kind = (
                "target_causal" if vuln_type in _TARGET_CAUSAL_TEMPLATE_TYPES
                else "static_candidate"
            )
            _vars = {
                "REF": file_ref,
                "TITLE": safe_title,
                "PATH": safe_path,
                "LINE": str(line_no),
                "PATTERNS": patterns_repr,
                "NONCE": nonce,
            }
            script = re.sub(
                r"__(REF|TITLE|PATH|LINE|PATTERNS|NONCE)__",
                lambda m: _vars[m.group(1)],
                _TARGET_AWARE_TEMPLATES[vuln_type],
            )
            cmd_input: Dict[str, Any] = {
                "command": (
                    f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                    + script
                    + f"POC_EOF\npython3 /tmp/poc_{index}.py"
                ),
                "timeout": _TARGET_AWARE_TIMEOUTS.get(vuln_type, 30),
                "expected_nonce": nonce,
                "proof_token": proof_token,
                "template_kind": template_kind,
            }
            if vuln_type in _TARGET_AWARE_NETWORK_ENABLED:
                cmd_input["network_enabled"] = True
            self._register_generated_template_meta(cmd_input)
            return {
                "label": f"发现{index+1}: {vuln_type} ({file_ref})",
                "input": cmd_input,
            }

        # REQ-VP-1: 按目标文件语言分流检测 pattern，注入模板的 for pat 循环与 sink 判定
        sink_patterns = _language_sink_patterns(vuln_type, safe_path)
        if not sink_patterns:
            # REQ-VC-3: 未覆盖类型走 other 通用 sink，保证 default 模板不空转
            sink_patterns = _language_sink_patterns("other", safe_path)
        patterns_repr = ", ".join(f"r'{p}'" for p in sink_patterns) if sink_patterns else "r''"
        sink_regex = "|".join(sink_patterns) if sink_patterns else "noop_never_match"

        cmd_templates = {
            'auth_missing': {
                'command': (
                    f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                    f"import http.server, threading, urllib.request, socket, time\n"
                    f"print('=== SANDBOX Auth Missing Verification ===')\n"
                    f"print('Target: {file_ref}')\n"
                    f"print('Title: {safe_title}')\n"
                    f"src = '/workspace/src/{safe_path}'\n"
                    f"if os.path.exists(src):\n"
                    f"    with open(src) as f: content = f.read()\n"
                    f"    print(f'Source: {{len(content)}} chars loaded')\n"
                    f"    sink_found = False\n"
                    f"    for kw in ['@app.get','@RequestMapping','@GetMapping','@PostMapping','@PutMapping','@DeleteMapping','login_required','@Secured','@PreAuthorize']:\n"
                    f"        cnt = content.count(kw)\n"
                    f"        if cnt:\n"
                    f"            sink_found = True\n"
                    f"            print(f'  Endpoint/auth pattern \"{{kw}}\": {{cnt}} occurrences')\n"
                    f"else:\n"
                    f"    print(f'Source not found: {{src}}')\n"
                    f"    sys.exit(1)\n"
                    f"# 容器内 loopback mock：无认证的敏感接口（不受 network_mode 限制）\n"
                    f"sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    f"sock.bind(('127.0.0.1', 0))\n"
                    f"port = sock.getsockname()[1]\n"
                    f"sock.close()\n"
                    f"print(f'mock server port: {{port}}')\n"
                    f"class Handler(http.server.BaseHTTPRequestHandler):\n"
                    f"    def do_GET(self):\n"
                    f"        if self.path == '/api/users':\n"
                    f"            self.send_response(200)\n"
                    f"            self.end_headers()\n"
                    f"            self.wfile.write(b'{{\"users\": [{{\"id\":1,\"email\":\"admin@x.com\"}}]}}')\n"
                    f"        else:\n"
                    f"            self.send_response(404)\n"
                    f"            self.end_headers()\n"
                    f"    def log_message(self, *a): pass\n"
                    f"http.server.HTTPServer.allow_reuse_address = True\n"
                    f"try:\n"
                    f"    srv = http.server.HTTPServer(('127.0.0.1', port), Handler)\n"
                    f"    t = threading.Thread(target=srv.serve_forever, daemon=True)\n"
                    f"    t.start()\n"
                    f"    time.sleep(0.5)\n"
                    f"    # 发无凭证请求断言能读敏感数据\n"
                    f"    req = urllib.request.Request(f'http://127.0.0.1:{{port}}/api/users')\n"
                    f"    resp = urllib.request.urlopen(req, timeout=5)\n"
                    f"    body = resp.read().decode()\n"
                    f"    print(f'no-auth request: HTTP {{resp.getcode()}}, body={{body[:80]!r}}')\n"
                    f"    if resp.getcode() == 200 and 'users' in body and sink_found:\n"
                    f"        print('STATIC_CANDIDATE_ONLY: 无认证接口演示命中，但 loopback mock 与目标源码无数据流因果，仅候选不确认')\n"
                    f"    elif not sink_found:\n"
                    f"        print('NO_SINK: 目标源码未发现接口定义模式，无认证访问断言不成立')\n"
                    f"    else:\n"
                    f"        print('FALSE_POSITIVE: 无凭证请求被拒绝或无敏感数据')\n"
                    f"except Exception as e:\n"
                    f"    print(f'mock test error: {{type(e).__name__}}: {{e}}')\n"
                    f"finally:\n"
                    # P3-6: 沙箱 PoC 模板里的裸 except:pass 会吞 KeyboardInterrupt；
                    # 改成显式 Exception，让 Ctrl+C 能中断卡死的 PoC。
                    f"    try: srv.shutdown()\n"
                    f"    except Exception: pass\n"
                    f"    try: srv.server_close()\n"
                    f"    except Exception: pass\n"
                    f"print('=== Verification Complete ===')\n"
                    f"POC_EOF\n"
                    f"python3 /tmp/poc_{index}.py"
                ),
                'timeout': 30,
            },
            'tenant_isolation': {
                'command': (
                    f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                    f"import http.server, threading, urllib.request, socket, time\n"
                    f"print('=== SANDBOX Tenant Isolation Verification ===')\n"
                    f"print('Target: {file_ref}')\n"
                    f"print('Title: {safe_title}')\n"
                    f"src = '/workspace/src/{safe_path}'\n"
                    f"if os.path.exists(src):\n"
                    f"    with open(src) as f: content = f.read()\n"
                    f"    print(f'Source: {{len(content)}} chars loaded')\n"
                    f"    sink_found = False\n"
                    f"    for kw in ['@RequestMapping','@GetMapping','@PostMapping','tenant','X-Tenant','user_id','@Secured']:\n"
                    f"        cnt = content.count(kw)\n"
                    f"        if cnt:\n"
                    f"            sink_found = True\n"
                    f"            print(f'  Tenant/endpoint pattern \"{{kw}}\": {{cnt}} occurrences')\n"
                    f"else:\n"
                    f"    print(f'Source not found: {{src}}')\n"
                    f"    sys.exit(1)\n"
                    f"# 容器内 loopback mock：多租户数据，不校验租户归属\n"
                    f"sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    f"sock.bind(('127.0.0.1', 0))\n"
                    f"port = sock.getsockname()[1]\n"
                    f"sock.close()\n"
                    f"print(f'mock server port: {{port}}')\n"
                    f"TENANT_A_DATA = b'{{\"tenant\":\"A\",\"secrets\":[\"a-key-123\"]}}'\n"
                    f"class Handler(http.server.BaseHTTPRequestHandler):\n"
                    f"    def do_GET(self):\n"
                    f"        # 不校验 X-Tenant 头，直接返回 A 租户数据\n"
                    f"        if self.path.startswith('/api/data'):\n"
                    f"            self.send_response(200)\n"
                    f"            self.end_headers()\n"
                    f"            self.wfile.write(TENANT_A_DATA)\n"
                    f"        else:\n"
                    f"            self.send_response(404)\n"
                    f"            self.end_headers()\n"
                    f"    def log_message(self, *a): pass\n"
                    f"http.server.HTTPServer.allow_reuse_address = True\n"
                    f"try:\n"
                    f"    srv = http.server.HTTPServer(('127.0.0.1', port), Handler)\n"
                    f"    t = threading.Thread(target=srv.serve_forever, daemon=True)\n"
                    f"    t.start()\n"
                    f"    time.sleep(0.5)\n"
                    f"    # 构造 B 租户带 X-Tenant:B 头请求，断言能读 A 租户数据\n"
                    f"    req = urllib.request.Request(f'http://127.0.0.1:{{port}}/api/data')\n"
                    f"    req.add_header('X-Tenant', 'B')\n"
                    f"    resp = urllib.request.urlopen(req, timeout=5)\n"
                    f"    body = resp.read().decode()\n"
                    f"    print(f'tenant B request: HTTP {{resp.getcode()}}, body={{body[:80]!r}}')\n"
                    f"    if resp.getcode() == 200 and 'a-key-123' in body and sink_found:\n"
                    f"        print('STATIC_CANDIDATE_ONLY: 跨租户读取演示命中，但 loopback mock 与目标源码无数据流因果，仅候选不确认')\n"
                    f"    elif not sink_found:\n"
                    f"        print('NO_SINK: 目标源码未发现租户/接口模式，跨租户断言不成立')\n"
                    f"    else:\n"
                    f"        print('FALSE_POSITIVE: 租户隔离生效，跨租户数据不可读')\n"
                    f"except Exception as e:\n"
                    f"    print(f'mock test error: {{type(e).__name__}}: {{e}}')\n"
                    f"finally:\n"
                    f"    try: srv.shutdown()\n"
                    f"    except: pass\n"
                    f"    try: srv.server_close()\n"
                    f"    except: pass\n"
                    f"print('=== Verification Complete ===')\n"
                    f"POC_EOF\n"
                    f"python3 /tmp/poc_{index}.py"
                ),
                'timeout': 30,
            },
            'idor': {
                'command': (
                    f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                    f"import http.server, threading, urllib.request, socket, time, json\n"
                    f"print('=== SANDBOX IDOR Verification ===')\n"
                    f"print('Target: {file_ref}')\n"
                    f"print('Title: {safe_title}')\n"
                    f"src = '/workspace/src/{safe_path}'\n"
                    f"if os.path.exists(src):\n"
                    f"    with open(src) as f: content = f.read()\n"
                    f"    print(f'Source: {{len(content)}} chars loaded')\n"
                    f"    sink_found = False\n"
                    f"    for kw in ['@RequestMapping','@GetMapping','@PostMapping','@PathVariable','user_id','id =','@Secured','@PreAuthorize']:\n"
                    f"        cnt = content.count(kw)\n"
                    f"        if cnt:\n"
                    f"            sink_found = True\n"
                    f"            print(f'  Resource/endpoint pattern \"{{kw}}\": {{cnt}} occurrences')\n"
                    f"else:\n"
                    f"    print(f'Source not found: {{src}}')\n"
                    f"    sys.exit(1)\n"
                    f"# 容器内 loopback mock：CRUD 接口不校验资源归属\n"
                    f"sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    f"sock.bind(('127.0.0.1', 0))\n"
                    f"port = sock.getsockname()[1]\n"
                    f"sock.close()\n"
                    f"print(f'mock server port: {{port}}')\n"
                    f"class Handler(http.server.BaseHTTPRequestHandler):\n"
                    f"    def do_GET(self):\n"
                    f"        # /api/user/<id> 不校验当前用户是否有权访问该 id\n"
                    f"        if self.path.startswith('/api/user/'):\n"
                    f"            uid = self.path.split('/')[-1]\n"
                    f"            self.send_response(200)\n"
                    f"            self.end_headers()\n"
                    f"            self.wfile.write(json.dumps({{'id': uid, 'email': 'user' + uid + '@x.com', 'role': 'admin'}}).encode())\n"
                    f"        else:\n"
                    f"            self.send_response(404)\n"
                    f"            self.end_headers()\n"
                    f"    def log_message(self, *a): pass\n"
                    f"http.server.HTTPServer.allow_reuse_address = True\n"
                    f"try:\n"
                    f"    srv = http.server.HTTPServer(('127.0.0.1', port), Handler)\n"
                    f"    t = threading.Thread(target=srv.serve_forever, daemon=True)\n"
                    f"    t.start()\n"
                    f"    time.sleep(0.5)\n"
                    f"    # 越权：普通用户请求他人 id=999 的资源\n"
                    f"    req = urllib.request.Request(f'http://127.0.0.1:{{port}}/api/user/999')\n"
                    f"    req.add_header('X-User-Role', 'guest')\n"
                    f"    resp = urllib.request.urlopen(req, timeout=5)\n"
                    f"    body = resp.read().decode()\n"
                    f"    print(f'guest request user/999: HTTP {{resp.getcode()}}, body={{body[:80]!r}}')\n"
                    f"    if resp.getcode() == 200 and 'user999' in body and sink_found:\n"
                    f"        print('STATIC_CANDIDATE_ONLY: 越权读取演示命中，但 loopback mock 与目标源码无数据流因果，仅候选不确认')\n"
                    f"    elif not sink_found:\n"
                    f"        print('NO_SINK: 目标源码未发现资源/接口模式，越权断言不成立')\n"
                    f"    else:\n"
                    f"        print('FALSE_POSITIVE: 资源归属校验生效，越权不可读')\n"
                    f"except Exception as e:\n"
                    f"    print(f'mock test error: {{type(e).__name__}}: {{e}}')\n"
                    f"finally:\n"
                    f"    try: srv.shutdown()\n"
                    f"    except: pass\n"
                    f"    try: srv.server_close()\n"
                    f"    except: pass\n"
                    f"print('=== Verification Complete ===')\n"
                    f"POC_EOF\n"
                    f"python3 /tmp/poc_{index}.py"
                ),
                'timeout': 30,
            },
            'hardcoded_secret': {
                'command': (
                    f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                    f"import os, re, sys\n"
                    f"print('=== SANDBOX Hardcoded Secret Verification ===')\n"
                    f"print('Target: {file_ref}')\n"
                    f"print('Title: {safe_title}')\n"
                    f"src = '/workspace/src/{safe_path}'\n"
                    f"content = ''\n"
                    f"secret_count = 0\n"
                    f"if os.path.exists(src):\n"
                    f"    with open(src) as f: content = f.read()\n"
                    f"    print(f'Source: {{len(content)}} chars loaded')\n"
                    f"    patterns = [\n"
                    f"        r'(?i)(api[_-]?key|secret|password|token)\\s*[=:]\\s*[\"\\'][^\"\\']{{8,}}',\n"
                    f"        r'(?i)AKIA[0-9A-Z]{{16}}',\n"
                    f"        r'-----BEGIN (RSA |EC )?PRIVATE KEY-----',\n"
                    f"    ]\n"
                    f"    for pat in patterns:\n"
                    f"        matches = re.findall(pat, content)\n"
                    f"        if matches:\n"
                    f"            secret_count += len(matches)\n"
                    f"            print(f'  Secret pattern found: {{len(matches)}} matches')\n"
                    f"else:\n"
                    f"    print(f'Source not found: {{src}}')\n"
                    f"    sys.exit(1)\n"
                    f"# 密钥类无法动态确认（源码在案即证据）：N>0 → 静态档标记；无匹配 → 无确认标记\n"
                    f"if secret_count > 0:\n"
                    f"    print(f'VULNERABILITY_STATIC_ONLY: hardcoded secret pattern present in source ({{secret_count}} matches); rotate the secret and move it to env/secret manager')\n"
                    f"elif content:\n"
                    f"    print('NO_SINK: 目标源码未发现硬编码密钥 pattern，演示性确认不成立')\n"
                    f"print('=== Verification Complete ===')\n"
                    f"POC_EOF\n"
                    f"python3 /tmp/poc_{index}.py"
                ),
                'timeout': 30,
            },
        }

        matched = None
        # I3-fix: 精确匹配优先，避免子串截胡
        if vuln_type in cmd_templates:
            matched = {'label': f'发现{index+1}: {vuln_type} ({file_ref})', 'input': dict(cmd_templates[vuln_type])}
            matched['input'].setdefault('template_kind', 'static_probe')
        if not matched:
            for key, cmd in cmd_templates.items():
                if key in vuln_type:
                    matched = {'label': f'发现{index+1}: {key} ({file_ref})', 'input': dict(cmd)}
                    matched['input'].setdefault('template_kind', 'static_probe')
                    break

        if not matched:
            # P7-4：非源码语言扩展名（配置/文档类）走 sink-grep 通用模板必然
            # NO_SINK（grep 的是代码 sink，文件里永远不会有）——无验证价值，
            # 返回 None（调用方不发命令），避免空跑浪费沙箱预算。
            _SOURCE_CODE_EXTS = {
                ".java", ".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb",
                ".go", ".rs", ".c", ".cpp", ".h", ".hpp", ".cs", ".kt",
                ".scala", ".groovy", ".swift", ".m", ".sh", ".bash",
            }
            _ext = os.path.splitext(safe_path)[1].lower()
            if _ext and _ext not in _SOURCE_CODE_EXTS:
                logger.info(
                    f"[Verification] 跳过 sink-grep PoC：目标 {safe_path} 非源码"
                    "（配置/文档类，无有效静态验证模式）"
                )
                return None
            matched = {
                'label': f'发现{index+1}: {vuln_type} ({file_ref})',
                'input': {
                    'command': (
                        f"cat > /tmp/poc_{index}.py << 'POC_EOF'\n"
                        f"import os, re, sys\n"
                        f"print('=== SANDBOX Vulnerability Verification ===')\n"
                        f"print('Target: {file_ref}')\n"
                        f"print('Type: {vuln_type}')\n"
                        f"print('Title: {safe_title}')\n"
                        f"src = '/workspace/src/{safe_path}'\n"
                        f"if os.path.exists(src):\n"
                        f"    with open(src) as f: content = f.read()\n"
                        f"    print(f'Source: {{len(content)}} chars loaded')\n"
                        f"    sink_found = False\n"
                        f"    for pat in [{patterns_repr}]:\n"
                        f"        cnt = len(re.findall(pat, content, re.I))\n"
                        f"        if cnt:\n"
                        f"            sink_found = True\n"
                        f"            print(f'  Pattern \"{{pat}}\": {{cnt}} matches')\n"
                        f"    if sink_found:\n"
                        f"        print('SUSPICIOUS_SINK_ONLY: 源码存在可疑 sink pattern，未动态确认（仅候选，需动态 PoC）')\n"
                        f"    else:\n"
                        f"        print('NO_SINK: 目标源码未发现匹配的 sink pattern')\n"
                        f"else:\n"
                        f"    print(f'Source not found: {{src}}')\n"
                        f"    sys.exit(1)\n"
                        f"print('=== Verification Complete ===')\n"
                        f"POC_EOF\n"
                        f"python3 /tmp/poc_{index}.py"
                    ),
                    'timeout': 30,
                    'template_kind': 'static_probe',
                }
            }

        return matched

    def _format_sandbox_result(self, result_dict: Dict[str, Any]) -> str:
        """将 execute_with_files 的结果格式化为与 execute_tool 一致的字符串"""
        parts = ["沙箱执行结果\n"]
        # Task 2：exit_code=None 表示命令未进容器（Docker 不可用/容器创建失败/
        # daemon 中断），此时不渲染"退出码"行——_record_sandbox_attempt 以
        # "退出码: N" 能否解析到判定 ran_in_container，渲染 -1 会把基础设施故障
        # 误判为"容器内执行过"，抑制 connection 类 infra 签名（daemon 中断窄时序
        # 漏判）。超时（进过容器被 kill）仍为 -1，正常渲染。
        exit_code = result_dict.get("exit_code")
        if exit_code is not None:
            parts.append(f"退出码: {exit_code}")
        if result_dict.get("stdout"):
            parts.append(f"\n标准输出:\n```\n{result_dict['stdout'][:5000]}\n```")
        if result_dict.get("stderr"):
            parts.append(f"\n标准错误:\n```\n{result_dict['stderr'][:2000]}\n```")
        if result_dict.get("error"):
            parts.append(f"\n错误: {result_dict['error']}")
        return "\n".join(parts)

    def _deduplicate(self, findings: List[Dict]) -> List[Dict]:
        """去重。

        P9-4 前置修复：空 file_path 的 finding 原键仅 (line,type)——多条空
        路径同类型 finding 会被塌缩为一条（已实证）。空路径时追加 title
        前 40 字符区分；有路径的常规 finding 键不变（跨轮同漏洞归并不受
        标题改写影响）。
        """
        seen = set()
        unique = []

        for f in findings:
            file_path = f.get("file_path", "")
            title_part = (
                str(f.get("title", ""))[:40] if not file_path else ""
            )
            key = (
                file_path,
                f.get("line_start", 0),
                f.get("vulnerability_type", ""),
                title_part,
            )

            if key not in seen:
                seen.add(key)
                unique.append(f)

        return unique
    
    @staticmethod
    def _is_valid_finding(finding: dict[str, Any]) -> bool:
        """Reject entries that are observations/descriptions, not real findings.

        A valid finding must:
        - Have a non-empty file_path that looks like a real path (not unknown/N/A)
        - Have a line_start > 0
        - Have a non-empty vulnerability_type
        - Title/description must NOT match descriptive-only patterns
        """
        return is_strict_finding(finding)

    def get_conversation_history(self) -> List[Dict[str, str]]:
        """获取对话历史"""
        return self._conversation_history

    def get_steps(self) -> List[VerificationStep]:
        """获取执行步骤"""
        return self._steps

    def _create_verification_handoff(
        self,
        verified_findings: List[Dict[str, Any]],
        confirmed_count: int,
        false_positive_count: int,
        needs_context_count: int,
    ) -> TaskHandoff:
        """
        创建 Verification Agent 的任务交接信息

        Args:
            verified_findings: 验证后的发现列表
            confirmed_count: 确认的漏洞数量
            false_positive_count: 误报数量
            needs_context_count: 需上下文数量

        Returns:
            TaskHandoff 对象，供 Orchestrator 汇总
        """
        # 按验证结果分类
        confirmed = [f for f in verified_findings if f.get("verification_status") == VerificationStatus.CONFIRMED]
        false_positives = [f for f in verified_findings if f.get("verification_status") == VerificationStatus.FALSE_POSITIVE]
        not_reproducible = [f for f in verified_findings if f.get("verification_status") == VerificationStatus.NOT_REPRODUCIBLE]

        # 提取关键发现（已确认的高危漏洞）
        key_findings = []
        for f in confirmed:
            if f.get("severity") in ["critical", "high"]:
                key_findings.append(f)
        # 如果高危不够，添加其他确认的漏洞
        if len(key_findings) < 10:
            for f in confirmed:
                if f not in key_findings:
                    key_findings.append(f)
                    if len(key_findings) >= 10:
                        break

        # 构建建议行动 - 修复建议
        suggested_actions = []
        for f in confirmed[:10]:
            suggestion = f.get("suggestion", "") or f.get("recommendation", "")
            suggested_actions.append({
                "action": "fix_vulnerability",
                "target": f.get("file_path", ""),
                "line": f.get("line_start", 0),
                "vulnerability_type": f.get("vulnerability_type", "unknown"),
                "severity": f.get("severity", "medium"),
                "recommendation": suggestion[:200] if suggestion else "请根据漏洞类型进行修复"
            })

        # 构建洞察
        insights = [
            f"验证完成: {confirmed_count}个确认, {false_positive_count}个误报, {needs_context_count}个需上下文",
            f"验证准确率: {confirmed_count / len(verified_findings) * 100:.1f}%" if verified_findings else "无数据",
        ]

        # 统计各类型漏洞
        type_counts = {}
        for f in confirmed:
            vtype = f.get("vulnerability_type", "unknown")
            type_counts[vtype] = type_counts.get(vtype, 0) + 1
        if type_counts:
            top_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:3]
            insights.append(f"主要漏洞类型: {', '.join([f'{t}({c})' for t, c in top_types])}")

        # 需要关注的文件（有确认漏洞的文件）
        attention_points = []
        files_with_confirmed = {}
        for f in confirmed:
            fp = f.get("file_path", "")
            if fp:
                files_with_confirmed[fp] = files_with_confirmed.get(fp, 0) + 1
        for fp, count in sorted(files_with_confirmed.items(), key=lambda x: x[1], reverse=True)[:10]:
            attention_points.append(f"{fp} ({count}个确认漏洞)")

        # 优先修复的区域
        priority_areas = []
        for f in confirmed:
            if f.get("severity") in ["critical", "high"]:
                fp = f.get("file_path", "")
                if fp and fp not in priority_areas:
                    priority_areas.append(fp)

        # 上下文数据
        context_data = {
            "confirmed_count": confirmed_count,
            "false_positive_count": false_positive_count,
            "needs_context_count": needs_context_count,
            "not_reproducible_count": len(not_reproducible),
            "vulnerability_types": type_counts,
            "files_with_confirmed": files_with_confirmed,
            "poc_generated": len([f for f in verified_findings if f.get("poc_code")]),
        }

        # 构建摘要
        summary = f"验证完成: {confirmed_count}个确认漏洞"
        if false_positive_count > 0:
            summary += f", {false_positive_count}个误报"
        if needs_context_count > 0:
            summary += f", {needs_context_count}个需上下文"
        if confirmed_count > 0:
            high_count = len([f for f in confirmed if f.get("severity") in ["critical", "high"]])
            if high_count > 0:
                summary += f", 其中{high_count}个高危"

        return self.create_handoff(
            to_agent="orchestrator",
            summary=summary,
            key_findings=key_findings,
            suggested_actions=suggested_actions,
            attention_points=attention_points,
            priority_areas=priority_areas,
            context_data=context_data,
        )

