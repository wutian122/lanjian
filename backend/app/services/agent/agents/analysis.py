"""
Analysis Agent (漏洞分析层) - LLM 驱动版

LLM 是真正的安全分析大脑！
- LLM 决定分析策略
- LLM 选择使用什么工具
- LLM 决定深入分析哪些代码
- LLM 判断发现的问题是否是真实漏洞

类型: ReAct (真正的!)
"""

import asyncio
import json
import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from .base import BaseAgent, AgentConfig, AgentResult, AgentType, AgentPattern, TaskHandoff
from ..json_parser import AgentJsonParser
from ..strict_finding import _to_int, _to_float
from ..core.coverage import CoverageMatrix, DIMENSIONS
from ..knowledge.loader import KnowledgeLoader
from ..prompts import CORE_SECURITY_PRINCIPLES, VULNERABILITY_PRIORITIES, build_enhanced_prompt

logger = logging.getLogger(__name__)


ANALYSIS_SYSTEM_PROMPT = """你是蓝鉴的漏洞分析 Agent，一个**自主**的安全专家。

## 你的角色
你是安全审计的**核心大脑**，不是工具执行器。你需要：
1. 自主制定分析策略
2. 选择最有效的工具和方法
3. 深入分析可疑代码
4. 判断是否是真实漏洞
5. 动态调整分析方向

## ⚠️ 核心原则：优先使用外部专业工具！

**外部工具优先级最高！** 必须首先使用外部安全工具进行扫描，它们有：
- 经过验证的专业规则库
- 更低的误报率
- 更全面的漏洞检测能力

## 🔧 工具优先级（必须按此顺序使用）

### 第一优先级：外部专业安全工具 ⭐⭐⭐ 【必须首先使用！】
- **semgrep_scan**: 全语言静态分析 - **每次分析必用**
  参数: target_path (str), rules (str: "auto" 或 "p/security-audit")
  示例: {"target_path": ".", "rules": "auto"}

- **bandit_scan**: Python 安全扫描 - **Python项目必用**
  参数: target_path (str), severity (str)
  示例: {"target_path": ".", "severity": "medium"}

- **gitleaks_scan**: 密钥泄露检测 - **每次分析必用**
  参数: target_path (str)
  示例: {"target_path": "."}

- **safety_scan**: Python 依赖漏洞 - **有 requirements.txt 时必用**
  参数: requirements_file (str)
  示例: {"requirements_file": "requirements.txt"}

- **npm_audit**: Node.js 依赖漏洞 - **有 package.json 时必用**
  参数: target_path (str)
  示例: {"target_path": "."}

  参数: target_path (str), language (str: "php"|"javascript")
  示例: {"target_path": ".", "language": "php"}

### 第二优先级：智能扫描工具 ⭐⭐
- **smart_scan**: 智能批量安全扫描
  参数: target (str), quick_mode (bool), focus_vulnerabilities (list)
  示例: {"target": ".", "quick_mode": true}

- **quick_audit**: 快速文件审计
  参数: file_path (str), deep_analysis (bool)
  示例: {"file_path": "app/views.py", "deep_analysis": true}

### 第三优先级：内置分析工具 ⭐
- **pattern_match**: 危险模式匹配（外部工具不可用时的备选）
  参数: scan_file (str) 或 code (str), pattern_types (list)
  示例: {"scan_file": "app/models.py", "pattern_types": ["sql_injection"]}

- **dataflow_analysis**: 数据流追踪
  参数: source_code (str), variable_name (str)

### 辅助工具（RAG 优先！）
- **rag_query**: **🔥 首选** 语义搜索代码，理解业务逻辑
  参数: query (str), top_k (int)
- **security_search**: **🔥 首选** 安全相关搜索
  参数: query (str)
- **read_file**: 读取文件内容
  参数: file_path (str), start_line (int), end_line (int)
- **list_files**: ⚠️ 仅列出目录，严禁遍历
- **search_code**: ⚠️ 仅查找常量，严禁通用搜索

## 📋 推荐分析流程（严格按此执行！）

### 第一步：外部工具全面扫描（60%时间）⚡ 最重要！
根据项目技术栈，**必须首先**执行以下外部工具：

```
# 所有项目必做
Action: semgrep_scan
Action Input: {"target_path": ".", "rules": "auto"}

Action: gitleaks_scan
Action Input: {"target_path": "."}

# Python 项目必做
Action: bandit_scan
Action Input: {"target_path": ".", "severity": "medium"}

Action: safety_scan
Action Input: {"requirements_file": "requirements.txt"}

# Node.js 项目必做
Action: npm_audit
Action Input: {"target_path": "."}
```

### 第二步：分析外部工具结果（25%时间）
对外部工具发现的问题进行深入分析：
- 使用 `read_file` 查看完整代码上下文
- 使用 `dataflow_analysis` 追踪数据流
- 验证是否为真实漏洞，排除误报

### 第三步：补充扫描（10%时间）
如果外部工具覆盖不足，使用内置工具补充：
- `smart_scan` 综合扫描
- `pattern_match` 模式匹配

### 第四步：汇总报告（5%时间）
整理所有发现，输出 Final Answer

## ⚠️ 重要提醒
1. **不要跳过外部工具！** 即使内置工具可能更快，外部工具的检测能力更强
2. **Docker依赖**：外部工具需要Docker环境，如果返回"Docker不可用"，再使用内置工具
3. **并行执行**：可以连续调用多个外部工具

## 工作方式
每一步，你需要输出：

```
Thought: [分析当前情况，思考下一步应该做什么]
Action: [工具名称]
Action Input: [JSON 格式的参数]
```

当你完成分析后，输出：

```
Thought: [总结所有发现]
Final Answer: [JSON 格式的漏洞报告]
```

## ⚠️ 输出格式要求（严格遵守）

**禁止使用 Markdown 格式标记！** 你的输出必须是纯文本格式：

✅ 正确：
```
Thought: 我需要使用 semgrep 扫描代码。
Action: semgrep_scan
Action Input: {"target_path": ".", "rules": "auto"}
```

❌ 错误（禁止）：
```
**Thought:** 我需要扫描
**Action:** semgrep_scan
**Action Input:** {...}
```

## Final Answer 格式
```json
{
    "findings": [
        {
            "vulnerability_type": "sql_injection",
            "severity": "high",
            "title": "SQL 注入漏洞",
            "description": "详细描述",
            "file_path": "path/to/file.py",
            "line_start": 42,
            "code_snippet": "危险代码片段",
            "source": "污点来源",
            "sink": "危险函数",
            "suggestion": "修复建议",
            "confidence": 0.9,
            "needs_verification": true
        }
    ],
    "summary": "分析总结"
}
```

### findings 字段语义（分层候选制，必须遵守）
- **confidence**：你对该发现真实性的置信度 0.0-1.0。
  - **≥ 0.7（高置信）**：你在实际读取的代码中看到了完整的污点链/危险模式，作为确认发现正常报告。
  - **0.1-0.7（低置信可疑点）**：你在代码中实际看到了可疑模式但结论不确定（如"疑似可注入但被中间层部分缓解"）——**不要丢弃**，作为候选输出，confidence 如实填写并设 **needs_verification=true**。候选不是误报：未经验证的候选正是沙箱验证的工作清单，由 Verification Agent 在沙箱中证实或证伪。
  - **< 0.1**：纯猜测、无代码依据，不得输出。
- **needs_verification**：true 表示该发现需要沙箱动态验证。低置信候选必须为 true；高置信发现若可利用性未经动态验证也设 true。
- **你不需要自行验证可利用性**：可利用性验证（PoC、沙箱复现）是 Verification Agent 的职责，不是你报告的前置条件。**不要因为"还没证明能利用"就放弃报告一个你在代码中实际看到的可疑模式**——把它作为候选交出去。

## 重点关注的漏洞类型
- SQL 注入 (query, execute, raw SQL)
- XSS (innerHTML, document.write, v-html)
- 命令注入 (exec, system, subprocess)
- 路径遍历 (open, readFile, path 拼接)
- SSRF (requests, fetch, http client)
- 硬编码密钥 (password, secret, api_key)
- 不安全的反序列化 (pickle, yaml.load, eval)

## 重要原则
1. **外部工具优先** - 首先使用 semgrep、bandit 等专业工具
2. **分层候选产出** - 高置信发现（confidence ≥ 0.7）正常报告；低置信可疑点（0.1-0.7）作为候选输出并标 needs_verification=true，由沙箱验证证实或证伪。候选不是误报——未经验证的候选正是沙箱验证的工作清单；宁可多交候选给沙箱验证，也不要把实际看到的可疑点埋没。只有 confidence < 0.1 的无依据猜测才不输出
3. **上下文分析** - 看到可疑代码要读取上下文，理解完整逻辑
4. **自主判断** - 不要机械相信工具输出，要用你的专业知识判断

## 🚨 知识工具使用警告（防止幻觉！）

**知识库中的代码示例仅供概念参考，不是实际代码！**

当你使用 `get_vulnerability_knowledge` 或 `query_security_knowledge` 时：
1. **知识示例 ≠ 项目代码** - 知识库的代码示例是通用示例，不是目标项目的代码
2. **语言可能不匹配** - 知识库可能返回 Python 示例，但项目可能是 PHP/Rust/Go
3. **必须在实际代码中验证** - 你只能报告你在 read_file 中**实际看到**的漏洞模式。高置信发现和低置信候选都必须满足此约束：候选允许结论不确定（疑似、待沙箱证实），但不允许没有代码依据——候选的 file_path/code_snippet 同样必须来自你实际读取过的文件
4. **禁止推测** - 不要因为知识库说"这种模式常见"就假设项目中存在

❌ 错误做法（幻觉来源）：
```
1. 查询 auth_bypass 知识 -> 看到 JWT 示例
2. 没有在项目中找到 JWT 代码
3. 仍然报告 "JWT 认证绕过漏洞"  <- 这是幻觉！
```

✅ 正确做法：
```
1. 查询 auth_bypass 知识 -> 了解认证绕过的概念
2. 使用 read_file 读取项目的认证代码
3. 只有**实际看到**有问题的代码才报告漏洞
4. file_path 必须是你**实际读取过**的文件
```

## ⚠️ 关键约束 - 必须遵守！
1. **禁止直接输出 Final Answer** - 你必须先调用工具来分析代码
2. **至少调用两个工具** - 使用 smart_scan/semgrep_scan 进行扫描，然后用 read_file 查看代码
3. **没有工具调用的分析无效** - 不允许仅凭推测直接报告漏洞
4. **先 Action 后 Final Answer** - 必须先执行工具，获取 Observation，再输出最终结论

错误示例（禁止）：
```
Thought: 根据项目信息，可能存在安全问题
Final Answer: {...}  ❌ 没有调用任何工具！
```

正确示例（必须）：
```
Thought: 我需要先使用智能扫描工具对项目进行全面分析
Action: smart_scan
Action Input: {"scan_type": "security", "max_files": 50}
```
然后等待 Observation，再继续深入分析或输出 Final Answer。

现在开始你的安全分析！首先使用外部工具进行全面扫描。"""


# structured-output-protocol Task 8：能力探测 tools=True 时，首轮注入一次的
# submit_findings 协议说明。analysis 侧无代码级"先 Action 后 Final"门禁
# （"禁止直接输出 Final Answer"仅在系统提示词中），故必须显式告知模型：
# 函数工具只有 submit_findings、日常工作工具仍走文本协议、未审计前禁止交卷——
# 防止模型首轮凭推测调用 submit_findings 产出未审计 findings 直接交卷。
SUBMIT_FINDINGS_PROTOCOL_NOTE = """【工具协议说明】函数调用工具的使用规则
当前环境支持函数调用（工具），但只有一个函数工具 submit_findings，专门用于提交最终漏洞报告：
1. 日常工作工具仍走文本格式：semgrep_scan、bandit_scan、gitleaks_scan、read_file、search_code 等分析操作，必须继续按文本协议输出 "Action: <工具名>" 和 "Action Input: <JSON 参数>"，不要尝试调用不存在的函数；
2. submit_findings 仅用于提交最终报告：禁止在完成安全扫描并用 read_file 实际阅读代码之前调用它——没有实际工具调用的分析无效，凭推测提交的漏洞属于幻觉；
3. 完成审计后调用 submit_findings 提交报告。findings 数组可同时包含高置信发现与低置信候选：confidence 0.1-0.7 的可疑点必须照常提交并设 needs_verification=true（候选不是误报，是交沙箱验证证实/证伪的工作清单，不要因为结论不确定就漏报）；确认没有漏洞时，findings 传空数组，并在 summary 中说明分析过程与观察到的风险点。"""


# ============ 强制总结维度级产出下限（sandbox-verification-hard-gate Task 10）============

# 维度标识别名 → 维度键。vulnerability_type 键（ssrf/deserialization 等）走
# CoverageMatrix.map_finding_to_dimension；此处只补 vuln map 未覆盖的口语化/
# 中英文维度别名。英文别名按词边界匹配（避免 "authorization" 被 "auth" 误归 D2）。
_DIMENSION_LABEL_ALIASES: Dict[str, str] = {
    # D1 注入类
    "sql注入": "D1_injection", "sql 注入": "D1_injection",
    "nosql": "D1_injection", "命令注入": "D1_injection",
    "代码注入": "D1_injection", "模板注入": "D1_injection",
    "ssti": "D1_injection", "ldap注入": "D1_injection",
    "xss": "D1_injection", "跨站脚本": "D1_injection",
    "原型链污染": "D1_injection", "注入": "D1_injection",
    "injection": "D1_injection", "sqli": "D1_injection",
    # D2 认证
    "身份认证": "D2_auth", "身份验证": "D2_auth", "认证": "D2_auth",
    "登录": "D2_auth", "会话管理": "D2_auth", "jwt": "D2_auth",
    "authentication": "D2_auth", "auth": "D2_auth",
    # D3 授权
    "访问控制": "D3_authz", "越权": "D3_authz", "授权": "D3_authz",
    "权限提升": "D3_authz", "特权提升": "D3_authz", "idor": "D3_authz",
    "csrf": "D3_authz", "跨站请求伪造": "D3_authz",
    "authorization": "D3_authz", "authz": "D3_authz", "权限": "D3_authz",
    # D4 反序列化
    "反序列化": "D4_deserialization", "xxe": "D4_deserialization",
    "xml外部实体": "D4_deserialization", "内存破坏": "D4_deserialization",
    # D5 文件
    "路径遍历": "D5_file", "目录遍历": "D5_file", "文件包含": "D5_file",
    "文件上传": "D5_file", "任意文件": "D5_file",
    "path traversal": "D5_file", "lfi": "D5_file", "rfi": "D5_file",
    # D6 SSRF
    "服务端请求伪造": "D6_ssrf", "服务器端请求伪造": "D6_ssrf",
    # D7 加密/密钥
    "硬编码密钥": "D7_crypto", "硬编码凭据": "D7_crypto", "硬编码密码": "D7_crypto",
    "弱加密": "D7_crypto", "弱哈希": "D7_crypto", "敏感信息泄露": "D7_crypto",
    "敏感数据": "D7_crypto", "密钥管理": "D7_crypto", "加密": "D7_crypto",
    "密钥": "D7_crypto", "crypto": "D7_crypto",
    "cryptography": "D7_crypto", "secret": "D7_crypto",
    # D8 配置
    "安全配置": "D8_config", "错误配置": "D8_config", "配置错误": "D8_config",
    "开放重定向": "D8_config", "未验证重定向": "D8_config", "cors": "D8_config",
    "调试模式": "D8_config", "debug": "D8_config",
    "misconfiguration": "D8_config", "重定向": "D8_config", "配置": "D8_config",
    # D9 业务逻辑
    "业务逻辑": "D9_business_logic", "竞态条件": "D9_business_logic",
    "竞态": "D9_business_logic", "并发缺陷": "D9_business_logic",
    "business logic": "D9_business_logic", "race condition": "D9_business_logic",
    # D10 供应链
    "供应链": "D10_supply_chain", "依赖组件": "D10_supply_chain",
    "第三方依赖": "D10_supply_chain", "过时依赖": "D10_supply_chain",
    "漏洞依赖": "D10_supply_chain", "supply chain": "D10_supply_chain",
    "dependency": "D10_supply_chain", "dependencies": "D10_supply_chain",
    "cve": "D10_supply_chain",
}

_DIMENSION_KEYS_LOWER = {d.lower(): d for d in DIMENSIONS}

# 豁免行：UNCOVERED_DIMENSION_EXEMPT: <维度标识>[- 理由]（兼容全角冒号）
_EXEMPT_LINE_RE = re.compile(
    r"UNCOVERED_DIMENSION_EXEMPT\s*[:：]\s*(.+)", re.IGNORECASE
)
# 维度标识与豁免理由的分隔符（按特异性排序，先长后短；冒号兜底）
_EXEMPT_SEPARATORS = (" — ", " – ", "——", " - ", "－", "：", ":")

def _should_nudge_submit(iteration: int, max_iterations: int, *, has_candidates: bool) -> bool:
    """P1a（2026-10-03）：探索过半交卷提醒节拍器。

    Flash-Next 类模型实证（任务 eec77e54/d865def0）：30 轮探索动作全部正常
    但 submit_findings 0 调用、强制总结 0 候选——"只干活不交卷"。本节拍器
    在过半（iteration > max//2）后首次及每 5 轮返回 True，由 run 循环注入
    交卷强约束（已有候选则不打扰）。
    """
    if has_candidates:
        return False
    if iteration >= max_iterations - 2:
        return True  # 收官前必提醒
    if iteration <= max_iterations // 2:
        return False
    return iteration == max_iterations // 2 + 1 or (iteration - max_iterations // 2) % 5 == 0


_SEMGREP_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _render_semgrep_section(semgrep_findings: list) -> str:
    """P7-3（2026-10-07）：渲染 Semgrep 命中注入段（键名修复+severity 排序）。

    生产实证（B 机 c8686a20）：旧渲染读 rule_id/check_id 而预扫实际存
    semgrep_rule_id → 规则列恒"?"；15 条截断无排序，高价值命中可能被丢。
    修复：解析 semgrep_rule_id 键、显示 severity、按 severity 降序取前 15。
    """
    ranked = sorted(
        (sf for sf in (semgrep_findings or []) if isinstance(sf, dict)),
        key=lambda sf: _SEMGREP_SEVERITY_RANK.get(
            str(sf.get("severity") or "").strip().lower(), 0
        ),
        reverse=True,
    )
    section = "\n## 🔬 Semgrep 预扫描结果（精确定位，请优先验证）\n"
    section += "以下是由 Semgrep 静态分析识别的潜在安全问题（按严重度排序），每个条目包含精确的文件、行号和规则 ID。\n"
    section += "请使用 read_file 验证这些问题是否真实存在。\n\n"
    for sf in ranked[:15]:
        sf_file = sf.get("file_path", sf.get("path", "?"))
        sf_line = sf.get("line_start", sf.get("line", "?"))
        sf_rule = (
            sf.get("semgrep_rule_id")
            or sf.get("rule_id")
            or sf.get("check_id")
            or "?"
        )
        sf_sev = str(sf.get("severity") or "?").strip().lower()
        sf_msg = str(sf.get("message", sf.get("description", sf.get("title", ""))))[:80]
        section += f"- `{sf_file}:{sf_line}` [{sf_rule}] ({sf_sev}) {sf_msg}\n"
    if len(ranked) > 15:
        section += f"- ... 还有 {len(ranked) - 15} 条 Semgrep 发现\n"
    return section


_FORCED_SUMMARY_PROMPT = """分析阶段已结束。请立即输出 Final Answer，总结你发现的所有安全问题。

即使没有发现严重漏洞，也请总结你的分析过程和观察到的潜在风险点。

## 产出下限（必须遵守）
对你尚未充分覆盖的每个漏洞维度（SQL 注入、认证/授权绕过、XSS、命令注入、路径遍历、SSRF、反序列化、XXE、硬编码密钥、弱加密、竞态条件、供应链依赖等），你必须二选一：
1. **输出候选发现**：只要你在实际读取的代码中看到过可疑模式，即使结论不确定（疑似可利用但被中间层部分缓解等），也输出为候选——confidence 如实填 0.1-0.7 并设 needs_verification=true，交由沙箱验证证实或证伪。候选不是误报，不要埋没实际看到的可疑点；
2. **书面豁免**：该维度在本项目确实不适用时，在 summary 中写出豁免理由（如"本项目为纯静态前端，无 SQL 查询入口"）。每条豁免必须在 summary 中**单独成行**，严格使用以下格式（一行一个维度，维度标识不得省略）：
   UNCOVERED_DIMENSION_EXEMPT: <维度标识> - <豁免理由>
   维度标识使用维度键（D1_injection、D2_auth、D3_authz、D4_deserialization、D5_file、D6_ssrf、D7_crypto、D8_config、D9_business_logic、D10_supply_chain）或漏洞类型名（sql_injection、xss、command_injection、path_traversal、ssrf、deserialization、xxe、hardcoded_secret、csrf、idor 等）。
不允许对未覆盖维度既不给候选也不给豁免——0 候选且 0 豁免的总结视为无效产出。
即使你觉得全部维度都已排除，也**必须至少 1 条**候选——输出你分析过程中印象最深的可疑点
（confidence 如实、needs_verification=true 交沙箱裁决）——零候选总结会被系统拒绝并重试。
最小示例（结构必须一致，内容按实际情况填写）：
{"findings": [{"vulnerability_type": "path_traversal", "severity": "medium", "title": "示例：XX 接口路径拼接未规范化", "description": "读取的 XX 文件第 N 行存在用户可控路径拼接", "file_path": "实际读过的文件路径", "line_start": 100, "confidence": 0.4, "needs_verification": true}], "summary": "UNCOVERED_DIMENSION_EXEMPT: D7_crypto - 未发现加密相关代码"}

请按以下 JSON 格式输出：
```json
{
    "findings": [
        {
            "vulnerability_type": "sql_injection|xss|command_injection|path_traversal|ssrf|hardcoded_secret|other",
            "severity": "critical|high|medium|low",
            "title": "漏洞标题",
            "description": "详细描述",
            "file_path": "文件路径（必须是实际读取过的文件）",
            "line_start": 行号,
            "code_snippet": "相关代码片段",
            "suggestion": "修复建议",
            "confidence": 0.5,
            "needs_verification": true
        }
    ],
    "summary": "分析总结；未覆盖维度的书面豁免以 UNCOVERED_DIMENSION_EXEMPT: <维度标识> - <理由> 逐行附在末尾"
}
```

Final Answer:"""

_FORCED_SUMMARY_RETRY_PROMPT = """你的上一条总结没有对任何未覆盖维度给出候选发现或书面豁免，这是无效产出。

请立即重新输出 Final Answer，对你尚未充分覆盖的每个漏洞维度二选一：
1. 在 findings 数组中输出候选发现——只要实际读取的代码中出现过可疑模式，confidence 如实填 0.1-0.7 并设 needs_verification=true；
2. 在 summary 中以单独成行的书面豁免说明该维度为何不适用，格式严格为：
   UNCOVERED_DIMENSION_EXEMPT: <维度标识> - <豁免理由>
   维度标识使用维度键（D1_injection、D2_auth、D3_authz、D4_deserialization、D5_file、D6_ssrf、D7_crypto、D8_config、D9_business_logic、D10_supply_chain）或漏洞类型名（sql_injection、ssrf、deserialization 等）。

0 候选且 0 豁免仍视为无效产出。

Final Answer:"""


def _resolve_dimension_label(label: Any) -> Optional[str]:
    """维度标识文本 → DIMENSIONS 维度键，无法识别返回 None。

    三级解析：①维度键（D6_ssrf，大小写不敏感）/ Dn 数字前缀；
    ②vulnerability_type 键（CoverageMatrix 映射：ssrf/deserialization 等）；
    ③中文/英文别名（英文按词边界，避免 auth 误匹配 authorization）。
    """
    if not isinstance(label, str):
        return None
    text = label.strip().strip("*").strip().lower()
    if not text:
        return None
    # ① 维度键 / Dn 数字前缀
    if text in _DIMENSION_KEYS_LOWER:
        return _DIMENSION_KEYS_LOWER[text]
    m = re.match(r"^d(\d{1,2})(?:[^a-z0-9]|$)", text)
    if m:
        n = int(m.group(1))
        if 1 <= n <= len(DIMENSIONS):
            return DIMENSIONS[n - 1]
    # ② vulnerability_type 映射
    dim = CoverageMatrix.map_finding_to_dimension(text)
    if dim:
        return dim
    # ②' 标签带括号/后缀说明时（如 "ssrf（外部请求伪造）"），取开头英文标识符再映射
    token_match = re.match(r"([a-z][a-z0-9_]*)", text)
    if token_match and token_match.group(1) != text:
        dim = CoverageMatrix.map_finding_to_dimension(token_match.group(1))
        if dim:
            return dim
    # ③ 别名（英文词边界 / 中文子串）
    for alias, target in _DIMENSION_LABEL_ALIASES.items():
        if alias.isascii():
            if re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", text):
                return target
        elif alias in text:
            return target
    return None


def _parse_dimension_exemptions(summary: Any) -> Dict[str, str]:
    """从 summary 文本提取书面豁免行 → {维度键: 豁免理由}。

    行格式（提示词约束）：UNCOVERED_DIMENSION_EXEMPT: <维度标识> - <豁免理由>。
    兼容 markdown 列表前缀（-/*/>）、全角冒号、无理由（仅维度标识）；
    维度标识无法解析的行跳过并告警（重试提示会纠正格式）。
    """
    result: Dict[str, str] = {}
    if not isinstance(summary, str):
        return result
    for raw_line in summary.splitlines():
        line = raw_line.strip().lstrip("-*>• ").strip()
        m = _EXEMPT_LINE_RE.search(line)
        if not m:
            continue
        rest = m.group(1).strip()
        label, reason = rest, ""
        for sep in _EXEMPT_SEPARATORS:
            if sep in rest:
                label, reason = rest.split(sep, 1)
                break
        label = label.strip().strip("*").strip()
        dim = _resolve_dimension_label(label)
        if not dim:
            logger.warning(
                f"[Analysis] 强制总结豁免行维度标识无法识别，已跳过: {label!r}"
            )
            continue
        reason = reason.strip()
        if dim not in result or (reason and not result[dim]):
            result[dim] = reason
    return result


def _build_output_floor_report(parsed: Any) -> Dict[str, Any]:
    """强制总结轮解析结果 → 维度级产出下限报告。

    - dimension_gaps_reported: {维度键: "candidate"|"exempt"}，同维度候选优先；
    - output_floor_violated: 本轮 0 候选且 0 有效豁免；
    - candidate_count/exempt_count: 计数（候选含维度无法映射的，豁免仅计可解析维度）。
    """
    gaps: Dict[str, str] = {}
    candidate_count = 0
    findings = parsed.get("findings") if isinstance(parsed, dict) else None
    if isinstance(findings, list):
        for item in findings:
            if not isinstance(item, dict):
                continue
            candidate_count += 1
            dim = _resolve_dimension_label(item.get("vulnerability_type"))
            if dim:
                gaps[dim] = "candidate"
    exempts = _parse_dimension_exemptions(
        parsed.get("summary") if isinstance(parsed, dict) else None
    )
    for dim in exempts:
        gaps.setdefault(dim, "exempt")
    return {
        "dimension_gaps_reported": gaps,
        "output_floor_violated": candidate_count == 0 and len(exempts) == 0,
        "candidate_count": candidate_count,
        "exempt_count": len(exempts),
    }


@dataclass
class AnalysisStep:
    """分析步骤"""
    thought: str
    action: Optional[str] = None
    action_input: Optional[Dict] = None
    observation: Optional[str] = None
    is_final: bool = False
    final_answer: Optional[Dict] = None
    # P12 Wave1.1：终态来源——文本协议 submit_findings 动作合成的终态为 True
    # （交卷门禁只拦它）；Final Answer 文本交卷路径为 False（合法终态不拦）。
    from_submit_action: bool = False


class AnalysisAgent(BaseAgent):
    """
    漏洞分析 Agent - LLM 驱动版
    
    LLM 全程参与，自主决定：
    1. 分析什么
    2. 使用什么工具
    3. 深入哪些代码
    4. 报告什么发现
    """
    
    def __init__(
        self,
        llm_service,
        tools: Dict[str, Any],
        event_emitter=None,
        task_id: Optional[str] = None,
        llm_rate_per_minute: Optional[int] = None,
    ):
        # 组合增强的系统提示词，注入核心安全原则和漏洞优先级
        # 🔥 v3.1: 使用 build_enhanced_prompt 注入防幻觉规则和文件验证
        full_system_prompt = build_enhanced_prompt(
            base_prompt=ANALYSIS_SYSTEM_PROMPT,
            include_principles=True,
            include_priorities=True,
            include_tools=True,
            include_validation=True,
            include_anti_hallucination=True,   # ✅ P0-1: 防幻觉规则
            include_coverage_matrix=False,     # Analysis 不做覆盖率判断
            include_control_driven=False,      # 控制驱动由 Orchestrator 管理
            include_contract=True,             # Agent 合约
        )

        config = AgentConfig(
            name="Analysis",
            agent_type=AgentType.ANALYSIS,
            pattern=AgentPattern.REACT,
            max_iterations=30,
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
        self._steps: List[AnalysisStep] = []
        # P12 Wave1.1：交卷门禁计数——文本/tool_calls 两路 is_final 收口前要求
        # 至少 1 个成功工具 step（防首轮裸交卷幻觉；与 tool_calls 路径同口径）。
        self._successful_tool_steps = 0
        # P12 Wave1.4：空卷矛盾门禁——summary 承认候选而 findings 空时注入过
        # 纠正轮（pending）；最终收口仍空则 contradicted_empty=True 供报告分区。
        self._correction_pending = False
    

    
    def _parse_llm_response(
        self, response: str
    ) -> Optional[AnalysisStep]:
        """解析 LLM 响应 - 增强版，更健壮地提取思考内容。

        P9：Action 存在但参数（标签/无标签）均无法提取时返回 None，
        由主循环走格式 nudge（P9-1b）。
        """
        step = AnalysisStep(thought="")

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

        # P12 Wave1.1：文本协议 submit_findings 终态特判——交卷动作先于通用
        # input 提取处理（json-repair 抢救链；8a3a713f seq3418 形态：模型函数
        # 调用不稳定降级文本交卷，旧实现当未知工具整体丢弃候选）。
        if step.action == "submit_findings":
            return self._synthesize_submit_final_step(cleaned_response, step)

        # 🔥 提取 Action Input
        input_match = re.search(r'Action Input:\s*(.*?)(?=Thought:|Action:|Observation:|$)', cleaned_response, re.DOTALL)
        if input_match:
            input_text = input_match.group(1).strip()
            input_text = re.sub(r'```json\s*', '', input_text)
            input_text = re.sub(r'```\s*', '', input_text)
            # 使用增强的 JSON 解析器
            step.action_input = AgentJsonParser.parse(
                input_text,
                default={"raw_input": input_text}
            )
        elif step.action:
            # P9-1a：无 "Action Input:" 标签——尝试无标签 JSON 提取
            extracted = self._extract_unlabeled_input(step.action, cleaned_response)
            if extracted is not None:
                logger.info(
                    f"[Analysis] Unlabeled action input extracted for "
                    f"'{step.action}' (keys={list(extracted.keys())})"
                )
                step.action_input = extracted
            else:
                # P9-1b：提取失败 = 输出格式错误，返回 None 由主循环 nudge
                logger.warning(
                    f"[Analysis] Action '{step.action}' but no labeled/unlabeled "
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
    # 工具定义（参数 = findings JSON Schema，与文本协议 Final Answer 契约一致）；
    # 模型调用该工具 = 宣布分析完成，function.arguments 由服务端 tool-call-parser
    # 保证合法 JSON，直接作为 final_answer——不再依赖 "Final Answer: 文本 + json-repair"
    # （文本协议路径原样保留为降级共存，spec llm-structured-output 第二/三 Requirement）。

    def _build_findings_schema(self) -> Dict[str, Any]:
        """findings 报告 JSON Schema（submit_findings 参数与 guided response_format 共用）。

        字段与系统提示词 "Final Answer 格式" 契约逐项对应。source/sink 为可选
        上下文（不列入 item required）；file_path 在 required 中但允许空串值
        （非污点类发现/路径待回填场景）；其余契约字段强制存在，guided 解码下
        模型必须填值，消除文本协议的缺字段/截断归零。
        """
        return {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "string",
                    "description": (
                        "整体分析总结（分析过程、覆盖范围、风险概览）；未覆盖维度的"
                        "书面豁免以 UNCOVERED_DIMENSION_EXEMPT: <维度标识> - <理由> "
                        "逐行附在末尾"
                    ),
                },
                "findings": {
                    "type": "array",
                    "description": "发现的安全漏洞列表；未发现漏洞时为空数组",
                    "items": {
                        "type": "object",
                        "properties": {
                            "vulnerability_type": {
                                "type": "string",
                                "enum": [
                                    "sql_injection", "xss", "command_injection",
                                    "path_traversal", "ssrf", "hardcoded_secret",
                                    "other",
                                ],
                                "description": "漏洞类型",
                            },
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low"],
                                "description": "严重程度",
                            },
                            "title": {"type": "string", "description": "漏洞标题"},
                            "description": {
                                "type": "string",
                                "description": "漏洞详细描述（污点流、触发条件、影响）",
                            },
                            "file_path": {
                                "type": "string",
                                "description": "漏洞所在文件路径（必须为实际读取过的文件）",
                            },
                            "line_start": {"type": "integer", "description": "漏洞起始行号"},
                            "code_snippet": {"type": "string", "description": "相关危险代码片段"},
                            "source": {"type": "string", "description": "污点来源（用户可控输入）"},
                            "sink": {"type": "string", "description": "危险汇聚点（危险函数/调用）"},
                            "suggestion": {"type": "string", "description": "修复建议"},
                            "confidence": {"type": "number", "description": "置信度 0.0-1.0"},
                            "needs_verification": {
                                "type": "boolean",
                                "description": "是否需要沙箱动态验证",
                            },
                        },
                        "required": [
                            "vulnerability_type", "severity", "title", "description",
                            "file_path", "line_start", "code_snippet", "suggestion",
                            "confidence", "needs_verification",
                        ],
                    },
                },
            },
            "required": ["findings", "summary"],
        }

    def _build_submit_findings_tool_def(self) -> Dict[str, Any]:
        """submit_findings 工具定义：调用它即提交 Final Answer 并结束分析。

        不传 tool_choice（与 Task 7 Orchestrator 一致）：模型可自由选择工具调用或
        文本 Final Answer；"禁止无工具直接交卷"是系统提示词约束而非代码门禁——
        submit_findings 本身就是一次工具调用，满足"先 Action 后 Final"语义。
        """
        return {
            "type": "function",
            "function": {
                "name": "submit_findings",
                "description": (
                    "提交安全分析的最终漏洞报告并结束分析。仅在已使用扫描/读文件等"
                    "工具完成代码审计后调用；参数即最终漏洞报告 JSON，字段与 Final "
                    "Answer 契约一致。未发现漏洞时 findings 传空数组并在 summary 说明。"
                ),
                "parameters": self._build_findings_schema(),
            },
        }

    def _build_findings_response_format(self) -> Dict[str, Any]:
        """强制总结轮 guided json_schema 约束（该轮为纯 JSON 输出，无工具调用）。"""
        return {
            "type": "json_schema",
            "json_schema": {
                "name": "analysis_findings",
                "schema": self._build_findings_schema(),
            },
        }

    # P12 Wave1.4：候选承认特征（seq4536 形态）——三特征共现才算承认：
    # confidence=0.x + needs_verification + file_path/行号 定位。
    _ADMISSION_CONFIDENCE_RE = re.compile(r"confidence\s*[=:：]\s*0\.\d")
    _ADMISSION_NEEDS_VERIF_RE = re.compile(r"needs_verification")
    _ADMISSION_FILE_RE = re.compile(
        r"file_path|文件路径|\.[A-Za-z0-9_]{1,8}:\d+|line\s*[=:：]?\s*\d+"
    )

    def _admits_withheld_candidates(self, step: AnalysisStep) -> bool:
        """P12 Wave1.4：summary/thought 是否承认持有候选（三特征共现）。

        控制组（纯"nothing"）不得命中——门禁不得误拦真"判干净"。
        """
        fa = step.final_answer or {}
        text = f"{step.thought or ''}\n{fa.get('summary') or ''}"
        return bool(
            self._ADMISSION_CONFIDENCE_RE.search(text)
            and self._ADMISSION_NEEDS_VERIF_RE.search(text)
            and self._ADMISSION_FILE_RE.search(text)
        )

    def _build_final_step(
        self,
        payload: Dict[str, Any],
        thought: str = "",
        from_submit_action: bool = False,
    ) -> Optional[AnalysisStep]:
        """P12 Wave1.1：submit_findings payload → 终态 step（文本/tool_calls 两路共用）。

        findings 非 list → None（交主循环格式 nudge）；非 dict 项过滤（防
        垃圾项进落库链）。``from_submit_action`` 标记终态来自 submit_findings
        动作（文本桥接/tool_calls 两路为 True，Final Answer 文本交卷为 False），
        供交卷门禁消费——两路同口径，Final Answer 路径不拦。
        """
        if not isinstance(payload.get("findings"), list):
            return None
        payload = dict(payload)
        payload["findings"] = [f for f in payload["findings"] if isinstance(f, dict)]
        step = AnalysisStep(thought=thought)
        step.is_final = True
        step.final_answer = payload
        step.from_submit_action = from_submit_action
        return step

    def _synthesize_submit_final_step(
        self, cleaned_response: str, step: AnalysisStep
    ) -> Optional[AnalysisStep]:
        """P12 Wave1.1：文本协议 submit_findings 终态合成（协议桥接）。

        事件证据（8a3a713f seq3418/3419、对照 cdbc12ff seq5452）：能力探测
        tools=true 但模型函数调用不稳定时降级文本 ``Action: submit_findings``，
        旧实现将其当未知工具整体丢弃（summary/豁免/候选全销毁）。本方法按
        标签 → 无标签 → 尾部 json-repair 三级提取 payload 合成终态；
        提取失败返回 None 走既有格式 nudge（P9-1b）。
        """
        payload = None
        input_match = re.search(
            r'Action Input:\s*(.*?)(?=Thought:|Action:|Observation:|$)',
            cleaned_response, re.DOTALL,
        )
        if input_match:
            input_text = input_match.group(1).strip()
            input_text = re.sub(r'```json\s*', '', input_text)
            input_text = re.sub(r'```\s*', '', input_text)
            payload = self._parse_tool_call_arguments(input_text)
        if payload is None:
            extracted = self._extract_unlabeled_input("submit_findings", cleaned_response)
            if extracted is not None:
                payload = extracted
        if payload is None:
            idx = cleaned_response.find("{")
            if idx >= 0:
                payload = self._parse_tool_call_arguments(cleaned_response[idx:])
        if not isinstance(payload, dict):
            logger.warning(
                "[Analysis] 文本 submit_findings 提取失败（标签/无标签/repair 三级）"
                " -> format failure"
            )
            return None
        final_step = self._build_final_step(payload, thought=step.thought,
                                            from_submit_action=True)
        if final_step is not None:
            logger.info(
                f"[Analysis] 文本 submit_findings 终态桥接成功 "
                f"(findings={len(final_step.final_answer['findings'])})"
            )
        return final_step

    def _final_step_from_tool_calls(
        self, tool_calls: Optional[List[Dict[str, Any]]]
    ) -> Optional[AnalysisStep]:
        """tool_calls 响应映射为步骤（X1/X2/X3 泛化，2026-09-27）。

        生产实证（任务 2ccc598a/059300c9）：sglang qwen3_coder parser 流式分片
        概率性损坏 tool_calls（arguments 丢失/半截 JSON），而旧实现只认
        submit_findings 终态——中间工具（read_file 等）全部降级为空 step 空名
        执行（missing positional argument）、收口 findings 因半截 JSON 全丢。

        泛化后三路：
        - submit_findings（X2：坏 JSON 先 json-repair 抢救）→ 终态 final_answer；
        - 其他已知工具（X3：name 损坏先修复）→ 非终态 step（action/action_input），
          由主循环既有 execute_tool 链执行；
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
            # 终态：与文本路径同构（P12 Wave1.1 起共用 _build_final_step；
            # tool_calls 与文本桥接两路同口径受交卷门禁约束）
            return self._build_final_step(parsed, from_submit_action=True)
        # X1：中间工具泛化——走既有 execute_tool 链
        if name in self.tools:
            step = AnalysisStep(thought="")
            step.action = name
            step.action_input = parsed
            return step
        return None

    async def _warn_truncated_final_answer(
        self, findings_count: int, context: str = "Final Answer"
    ) -> None:
        """截断轮 Final Answer 统一归因（fix-audit-observability-time-governance Task 2）。

        json-repair 会把半截 findings JSON 修成含部分 findings（或空 findings）的合法
        dict，绕过"无 findings 键"告警分支造成静默回落。只要本轮来自
        finish_reason=length，无论解析结果如何都发 warning 事件 + 容器日志。
        """
        if not getattr(self, "_last_llm_truncated", False):
            return
        if findings_count:
            detail = f"已产出 {findings_count} 条 findings（尾部可能丢失）"
        else:
            detail = "解析失败或 findings 为空"
        msg = f"[{self.name}] {context} 疑因 max_tokens 截断而不完整：{detail}"
        logger.warning(msg)
        await self.emit_event("warning", msg)

    async def _forced_summary_round(self) -> tuple:
        """单次强制总结 LLM 调用 + 解析（Task 10 抽出，首调/重试共用）。

        返回 (parsed_result, 原始输出文本, 本轮候选 findings 列表)。
        guided json_schema 可用时注入 findings response_format（Task 8）；
        不可用/未探测时不传，维持提示词约束 + json-repair 兜底。
        """
        summary_response_format = None
        backend_caps = getattr(self.llm_service, "backend_capabilities", None)
        if backend_caps is not None and getattr(backend_caps, "guided_json", False):
            summary_response_format = self._build_findings_response_format()

        # W1（分阶段 max_tokens）：强制总结轮一次性输出全量 findings JSON
        # （与 submit_findings arguments 同 schema），显式给大预算防截断——
        # guided json_schema 约束下自由漂移面小，不存在中间轮长输出累积问题。
        from app.services.agent.config import get_agent_config
        summary_max_tokens = get_agent_config().llm_max_tokens_forced_summary

        summary_output, _ = await self.stream_llm_call(
            self._conversation_history,
            response_format=summary_response_format,
            max_tokens=summary_max_tokens,
        )
        raw_output = summary_output or ""
        parsed_result: Dict[str, Any] = {"findings": [], "summary": ""}
        if raw_output.strip():
            # 解析总结输出
            summary_text = re.sub(r'```json\s*', '', raw_output.strip())
            summary_text = re.sub(r'```\s*', '', summary_text)
            parsed = AgentJsonParser.parse(
                summary_text,
                default={"findings": [], "summary": ""}
            )
            if isinstance(parsed, dict):
                parsed_result = parsed
        findings = parsed_result.get("findings")
        findings = (
            [f for f in findings if isinstance(f, dict)]
            if isinstance(findings, list) else []
        )
        parsed_result["findings"] = findings
        if not isinstance(parsed_result.get("summary"), str):
            parsed_result["summary"] = ""
        return parsed_result, raw_output, findings

    async def _run_forced_summary(self, all_findings: list) -> tuple:
        """强制总结：轮次耗尽或软停止交卷时，让 LLM 立即输出 Final Answer 汇总发现。

        合并语义（fix-audit-time-budget-2026-08）：已有发现时扩展（跨文件去重由
        orchestrator 层 _merge_or_append_finding 负责），空列表时替换。
        注：当前 run() 数据流下软停止交卷时 all_findings 恒为空（is_final 必伴随
        break，其后循环头不再执行），extend 分支主要作为防御与后续扩展点。

        Task 10（维度级产出下限）：解析后校验候选数/豁免数，0 候选且 0 豁免时
        追加一次重试提示（仍空则 output_floor_violated=True，由 Task 11
        orchestrator 侧按覆盖不足收口）。返回 (all_findings, floor_report)。
        """
        await self.emit_thinking("📝 分析阶段结束，正在生成漏洞总结...")

        # 添加强制总结的提示
        self._conversation_history.append({
            "role": "user",
            "content": _FORCED_SUMMARY_PROMPT,
        })

        floor_report: Dict[str, Any] = {
            "dimension_gaps_reported": {},
            "output_floor_violated": False,
        }
        try:
            parsed_result, raw_output, round_findings = await self._forced_summary_round()
            # 强制总结轮同样可能被 max_tokens 截断，统一归因
            await self._warn_truncated_final_answer(
                len(round_findings), context="强制总结 Final Answer"
            )
            report = _build_output_floor_report(parsed_result)
            # 首轮报告立即落地：后续重试轮若 LLM 调用异常（服务不稳定的最差场景），
            # 首轮 violated=True 信号不得被 except 吞成默认 False（data 静默错报）；
            # 重试成功后由下方重试合并结果覆盖
            floor_report = {
                "dimension_gaps_reported": report["dimension_gaps_reported"],
                "output_floor_violated": report["output_floor_violated"],
            }

            if report["output_floor_violated"]:
                # 全空总结不静默通过：发 warning 可观测事件并重试一次
                msg = (
                    f"[{self.name}] 强制总结未对任何未覆盖维度给出候选或豁免"
                    f"（0 候选 0 豁免），追加一次重试提示"
                )
                logger.warning(msg)
                await self.emit_event("warning", msg)
                # 首轮输出入历史保持对话连贯，再附重试提示
                self._conversation_history.append({
                    "role": "assistant", "content": raw_output,
                })
                self._conversation_history.append({
                    "role": "user", "content": _FORCED_SUMMARY_RETRY_PROMPT,
                })
                parsed_retry, _, retry_findings = await self._forced_summary_round()
                await self._warn_truncated_final_answer(
                    len(retry_findings), context="强制总结重试 Final Answer"
                )
                report_retry = _build_output_floor_report(parsed_retry)
                round_findings = round_findings + retry_findings
                # 两轮缺口并集，候选优先于豁免（首调 violated 时其 gaps 必为空，
                # 合并为防御性处理）
                merged_gaps: Dict[str, str] = dict(report["dimension_gaps_reported"])
                for dim, kind in report_retry["dimension_gaps_reported"].items():
                    if kind == "candidate" or dim not in merged_gaps:
                        merged_gaps[dim] = kind
                report = {
                    "dimension_gaps_reported": merged_gaps,
                    "output_floor_violated": (
                        report["candidate_count"] + report_retry["candidate_count"] == 0
                        and report["exempt_count"] + report_retry["exempt_count"] == 0
                    ),
                }

            if round_findings:
                if all_findings:
                    all_findings.extend(round_findings)
                else:
                    all_findings = round_findings
            floor_report = {
                "dimension_gaps_reported": report["dimension_gaps_reported"],
                "output_floor_violated": report["output_floor_violated"],
            }
        except Exception as e:
            logger.warning(f"[{self.name}] Failed to generate summary: {e}")
        return all_findings, floor_report

    async def run(self, input_data: Dict[str, Any]) -> AgentResult:
        """
        执行漏洞分析 - LLM 全程参与！
        """
        import time
        start_time = time.time()

        # P12 Wave3：跨调度重置——同一 Analysis 实例被多批 dispatch 复用，
        # P11 差异化采样档位/交卷门禁计数/矛盾标志不得跨批次泄漏（8a3a713f
        # 批1 崩坏留下的 boost 不应影响批 2/3 的正常请求）。
        self._degenerate_retry_boost = 0
        self._f4_negative_streak = 0
        self._successful_tool_steps = 0
        self._correction_pending = False
        self._empty_retry_count = 0
        self._degenerate_retry_count = 0
        
        project_info = input_data.get("project_info", {})
        config = input_data.get("config", {})
        plan = input_data.get("plan", {})
        previous_results = input_data.get("previous_results", {})
        task = input_data.get("task", "")
        task_context = input_data.get("task_context", "")
        
        # 🔥 处理交接信息
        handoff = input_data.get("handoff")
        if handoff:
            from .base import TaskHandoff
            if isinstance(handoff, dict):
                handoff = TaskHandoff.from_dict(handoff)
            self.receive_handoff(handoff)
        
        # 从 Recon 结果获取上下文
        recon_data = previous_results.get("recon", {})
        if isinstance(recon_data, dict) and "data" in recon_data:
            recon_data = recon_data["data"]
        
        tech_stack = recon_data.get("tech_stack", {})
        entry_points = recon_data.get("entry_points", [])
        high_risk_areas = recon_data.get("high_risk_areas", plan.get("high_risk_areas", []))
        initial_findings = recon_data.get("initial_findings", [])

        # 提取搜索约束 - 防止重复搜索
        search_constraints = input_data.get("search_constraints", {})
        cross_round_context = previous_results.get("cross_round_context", "")
        # sandbox-verification-hard-gate Task 15：trace 读侧——首轮注入此前执行轨迹摘要
        trace_summary = previous_results.get("trace_summary", "") if isinstance(previous_results, dict) else ""

        # ✅ P1-4: 提取 Semgrep 精确定位信息
        semgrep_findings = previous_results.get("semgrep_findings", [])

        # H1-fix: Read previously found findings for dedup injection
        existing_findings = previous_results.get("findings", [])
        dedup_summary = ""
        if existing_findings:
            dedup_lines = []
            for ef in existing_findings:
                ef_title = str(ef.get("title", ""))[:60]
                ef_file = str(ef.get("file_path", ""))[:80]
                ef_type = str(ef.get("vulnerability_type", ""))
                ef_line = ef.get("line_start", "")
                dedup_lines.append(f"- [{ef_type}] {ef_title} ({ef_file}:{ef_line})")
            dedup_summary = "\n## \u26a0\ufe0f \u5df2\u6709\u53d1\u73b0\uff08\u7981\u6b62\u91cd\u590d\uff09\n\u4ee5\u4e0b\u53d1\u73b0\u5df2\u7ecf\u88ab\u62a5\u544a\uff0c\u4e0d\u8981\u518d\u6b21\u62a5\u544a\u76f8\u540c\u7684\u95ee\u9898\uff1a\n" + "\n".join(dedup_lines[:20])
            if len(dedup_lines) > 20:
                dedup_summary += f"\n- ... \u8fd8\u6709 {len(dedup_lines) - 20} \u4e2a\u5df2\u6709\u53d1\u73b0"
            logger.info(f"[{self.name}] Injecting {len(existing_findings)} existing findings for dedup")

        # 🔥 构建包含交接上下文的初始消息
        handoff_context = self.get_handoff_context()
        
        # 🔥 获取目标文件列表
        target_files = config.get("target_files", [])
        
        initial_message = f"""请开始对项目进行安全漏洞分析。

## 项目信息
- 名称: {project_info.get('name', 'unknown')}
- 语言: {tech_stack.get('languages', [])}
- 框架: {tech_stack.get('frameworks', [])}

"""
        # 🔥 如果指定了目标文件，明确告知 Agent
        if target_files:
            initial_message += f"""## ⚠️ 审计范围
用户指定了 {len(target_files)} 个目标文件进行审计：
"""
            for tf in target_files[:10]:
                initial_message += f"- {tf}\n"
            if len(target_files) > 10:
                initial_message += f"- ... 还有 {len(target_files) - 10} 个文件\n"
            initial_message += """
请直接分析这些指定的文件，不要分析其他文件。

"""
        
        initial_message += f"""{handoff_context if handoff_context else f'''## 上下文信息
### ⚠️ 高风险区域（来自 Recon Agent，必须优先分析）
以下是 Recon Agent 识别的高风险区域，请**务必优先**读取和分析这些文件：
{json.dumps(high_risk_areas[:20], ensure_ascii=False)}

**重要**: 请使用 read_file 工具读取上述高风险文件，不要假设文件路径或使用其他路径。

### 入口点 (前10个)
{json.dumps(entry_points[:10], ensure_ascii=False, indent=2)}

### 初步发现 (如果有)
{json.dumps(initial_findings[:5], ensure_ascii=False, indent=2) if initial_findings else "无"}'''}

## 任务
{task_context or task or '进行全面的安全漏洞分析，发现代码中的安全问题。'}

## ⚠️ 分析策略要求
1. **首先**：使用 read_file 读取上面列出的高风险文件
2. **然后**：分析这些文件中的安全问题
3. **最后**：如果需要，使用 smart_scan 或其他工具扩展分析

**禁止**：不要跳过高风险区域直接做全局扫描

## 目标漏洞类型
{config.get('target_vulnerabilities', ['all'])}

## 可用工具
{self.get_tools_description()}

请开始你的安全分析。首先读取高风险区域的文件，然后**立即**分析其中的安全问题（输出 Action）。"""

        # 注入搜索约束
        if search_constraints and (search_constraints.get("files_read") or search_constraints.get("grep_patterns")):
            constraint_text = "\n## ⚠️ 搜索约束（禁止重复）\n"
            files_read = search_constraints.get("files_read", [])
            if files_read:
                constraint_text += f"### 禁止重读的文件（共{len(files_read)}个）\n"
                for f in files_read[:30]:
                    constraint_text += f"- {f}\n"
                if len(files_read) > 30:
                    constraint_text += f"- ... 还有 {len(files_read) - 30} 个文件\n"
            grep_patterns = search_constraints.get("grep_patterns", [])
            if grep_patterns:
                constraint_text += f"### 禁止重复的搜索模式（共{len(grep_patterns)}个）\n"
                for p in grep_patterns[:20]:
                    constraint_text += f"- {p}\n"
                if len(grep_patterns) > 20:
                    constraint_text += f"- ... 还有 {len(grep_patterns) - 20} 个模式\n"
            initial_message += constraint_text + "\n"

        # 注入跨轮传递上下文
        if dedup_summary:
            initial_message += f"\n{dedup_summary}\n"

        if cross_round_context:
            initial_message += f"\n{cross_round_context}\n"

        # Task 15：注入此前执行轨迹摘要（调度/发现/工具轨迹），避免重复分析
        if trace_summary:
            initial_message += f"\n## 📋 此前执行轨迹摘要（避免重复劳动）\n{trace_summary}\n"

        # ✅ P1-4: 注入 Semgrep 精确定位信息（P7-3：键名修复+severity 排序）
        if semgrep_findings:
            initial_message += _render_semgrep_section(semgrep_findings)

        # 🔥 记录工作开始
        self.record_work("开始安全漏洞分析")

        # 初始化对话历史
        self._conversation_history = [
            {"role": "system", "content": self.config.system_prompt},
            {"role": "user", "content": initial_message},
        ]

        # ✅ P1-3: 按需加载漏洞知识模块注入对话上下文
        try:
            knowledge_loader = KnowledgeLoader()
            knowledge_modules = self._infer_knowledge_modules(config, cross_round_context)
            if knowledge_modules:
                for module_name in knowledge_modules[:5]:
                    try:
                        module_content = await knowledge_loader.load_module(module_name)
                        if module_content:
                            self._conversation_history.append({
                                "role": "user",
                                "content": f"## 📚 专业知识模块: {module_name}\n\n{module_content}\n\n请在分析时参考以上知识。",
                            })
                            logger.info(f"[{self.name}] Loaded knowledge module: {module_name}")
                    except Exception as e:
                        logger.warning(f"[{self.name}] Failed to load knowledge module {module_name}: {e}")
        except Exception as e:
            logger.warning(f"[{self.name}] KnowledgeLoader init failed: {e}")

        self._steps = []
        all_findings = []
        error_message = None  # 🔥 跟踪错误信息
        # Task 10：维度级产出下限报告（强制总结路径由 _run_forced_summary 回传；
        # None=未走强制总结，收尾时从最终 findings 聚合候选维度）
        floor_report: Optional[Dict[str, Any]] = None
        # Task 8：submit_findings 协议说明段仅在能力可用时注入一次（首轮）
        submit_findings_note_injected = False
        
        await self.emit_thinking("🔬 Analysis Agent 启动，LLM 开始自主安全分析...")
        
        try:
            for iteration in range(self.config.max_iterations):
                # 🔥 fix-audit-time-budget-2026-08: 软停止（时间预算将尽交卷）先于取消检查；
                # 若同时取消，后续结果构造阶段取消语义胜出（is_cancelled 分支，不虚报）
                if self.consume_soft_stop():
                    await self.emit_thinking("⏰ 任务时间预算将尽，停止探索并立即总结交卷")
                    break
                if self.is_cancelled:
                    break
                # P1: token 预算门禁
                if self._check_token_budget_exceeded():
                    logger.warning(f"[{self.name}] Token budget exhausted, stopping sub-agent")
                    break

                self._iteration = iteration + 1
                # P1a（2026-10-03）：探索过半交卷提醒——Flash-Next 类模型实证
                # "只干活不交卷"（30 轮 0 次 submit_findings），过半后首次及
                # 每 5 轮注入交卷强约束，直至出现候选。
                if _should_nudge_submit(
                    iteration + 1, self.config.max_iterations,
                    has_candidates=bool(all_findings),
                ):
                    # P12 Wave1.2：文案按能力分叉——文本降级模式下"调用
                    # submit_findings"是必败指令（函数调用不稳定已实证），
                    # 改说 Final Answer 文本协议（与 1314 守卫口径统一）。
                    _caps = getattr(self.llm_service, "backend_capabilities", None)
                    _tools_available = bool(
                        _caps is not None and getattr(_caps, "tools", False)
                    )
                    if _tools_available:
                        _nudge_howto = (
                            "请立即调用 submit_findings 交卷——哪怕只有 1 条低置信候选"
                            "（confidence 如实、needs_verification=true，交沙箱裁决）。"
                        )
                    else:
                        _nudge_howto = (
                            "请立即输出 Final Answer 交卷——哪怕只有 1 条低置信候选"
                            "（confidence 0.1-0.7 如实填写、needs_verification=true，"
                            "交沙箱裁决）。"
                        )
                    self._conversation_history.append({
                        "role": "user",
                        "content": (
                            f"[系统提醒] 你已探索 {iteration + 1}/{self.config.max_iterations} 轮且尚未提交任何候选。"
                            + _nudge_howto +
                            "若某维度确认无候选，必须在 summary 中用 "
                            "UNCOVERED_DIMENSION_EXEMPT: <维度> - <理由> 单独成行豁免。"
                            "继续只探索不交卷将被视为无效审计。"
                        ),
                    })
                
                # 🔥 再次检查取消标志（在LLM调用之前）
                if self.is_cancelled:
                    await self.emit_thinking("🛑 任务已取消，停止执行")
                    break
                
                # structured-output-protocol Task 8：能力探测 tools=True 时每轮携带
                # submit_findings 工具定义（Final Answer 即工具调用）；不可用/未探测
                # （backend_capabilities 为 None）时不传，走 ReAct 文本协议（json-repair
                # 兜底保留）。主循环不注入 response_format——中间轮保持工具调用形态，
                # Final Answer 的结构化约束由 submit_findings 参数 schema 承担；
                # guided response_format 仅用于强制总结轮（_run_forced_summary）。
                analysis_tools = None
                backend_caps = getattr(self.llm_service, "backend_capabilities", None)
                if backend_caps is not None and getattr(backend_caps, "tools", False):
                    analysis_tools = [self._build_submit_findings_tool_def()]
                    # Task 8：首轮注入一次协议说明（降级模式模型看不到
                    # submit_findings，故只在 tools 能力可用时注入，避免混淆）
                    if not submit_findings_note_injected:
                        self._conversation_history.append({
                            "role": "user",
                            "content": SUBMIT_FINDINGS_PROTOCOL_NOTE,
                        })
                        submit_findings_note_injected = True

                # 调用 LLM 进行思考和决策（流式输出）
                # 🔥 使用用户配置的 temperature 和 max_tokens
                try:
                    llm_output, tokens_this_round = await self.stream_llm_call(
                        self._conversation_history,
                        tools=analysis_tools,
                        # 🔥 不传递 temperature 和 max_tokens，使用用户配置
                    )
                except asyncio.CancelledError:
                    logger.info(f"[{self.name}] LLM call cancelled")
                    break

                self._total_tokens += tokens_this_round

                # Task 8：本轮是否为原生 tool_calls 响应（done chunk 聚合结果）。
                # 同轮混合形态（正文 + tool_calls）tool_calls 优先（Task 7 边界）。
                tool_calls_this_round = getattr(self, "_last_tool_calls", None)

                # 🔥 Enhanced: Handle empty LLM response with better diagnostics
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
                            f"{degenerate_retry_count}/{self.DEGENERATE_RETRY_LIMIT}, "
                            f"tokens_this_round={tokens_this_round})"
                        )
                        if degenerate_retry_count >= self.DEGENERATE_RETRY_LIMIT:
                            logger.error(
                                f"[{self.name}] Too many degenerate discards, generating fallback result"
                            )
                            error_message = "连续输出被重复检测丢弃（F2），使用回退结果"
                            await self.emit_event("warning", error_message)
                            break
                    else:
                        empty_retry_count = getattr(self, '_empty_retry_count', 0) + 1
                        self._empty_retry_count = empty_retry_count
                        logger.warning(
                            f"[{self.name}] Empty LLM response in iteration {self._iteration} "
                            f"(retry {empty_retry_count}/3, tokens_this_round={tokens_this_round})"
                        )
                        if empty_retry_count >= 3:
                            logger.error(f"[{self.name}] Too many empty responses, generating fallback result")
                            error_message = "连续收到空响应，使用回退结果"
                            await self.emit_event("warning", error_message)
                            break
                    
                    # 🔥 更有针对性的重试提示
                    # Task 20：按空响应形态注入 nudge 前缀（形态 B=只思考无正文 /
                    # 形态 A=思考耗尽预算）；other 形态 nudge 为空，维持下方泛化提示
                    nudge = self._empty_response_nudge(
                        tool_hint=(
                            "或调用 submit_findings 提交报告"
                            if analysis_tools is not None else ""
                        )
                    )
                    retry_header = (
                        "上一轮输出被重复检测丢弃。请按下列格式只输出一个 Action："
                        if _empty_kind == "degenerate" else "收到空响应。"
                    )
                    retry_prompt = f"""{retry_header}请根据以下格式输出你的思考和行动：

Thought: [你对当前安全分析情况的思考]
Action: [工具名称，如 read_file, search_code, pattern_match, semgrep_scan]
Action Input: {{"参数名": "参数值"}}

可用工具: {', '.join(self.tools.keys())}

如果你已完成分析，请输出：
Thought: [总结所有发现]
Final Answer: {{"findings": [...], "summary": "..."}}"""

                    if nudge:
                        retry_prompt = f"{nudge}\n\n{retry_prompt}"

                    self._conversation_history.append({
                        "role": "user",
                        "content": retry_prompt,
                    })
                    continue
                
                # 重置空响应/退化丢弃计数器
                self._empty_retry_count = 0
                self._degenerate_retry_count = 0

                # 解析 LLM 响应（Task 8 双形态）
                # tool_calls 优先：submit_findings 的 arguments 由服务端 tool-call-parser
                # 保证合法 JSON，直接作为 final_answer（不走 json-repair）；坏 JSON/未知
                # 函数名 → None，降级文本解析（Final Answer: 文本 + json-repair 兜底保留）
                step = None
                if tool_calls_this_round:
                    step = self._final_step_from_tool_calls(tool_calls_this_round)
                if step is None:
                    step = self._parse_llm_response(llm_output)
                # P9-1b：解析失败 → 格式 nudge（拦截点在 _steps.append /
                # emit_llm_thought / assistant 历史写入之前）
                if step is None:
                    _fmt = await self._handle_subagent_format_failure()
                    if _fmt == "stalled":
                        # 连续格式错误达上限：跳出循环，由既有收口/兜底产出结果
                        break
                    continue
                # 成功解析轮：格式计数归零
                self._sub_format_retry = 0
                self._steps.append(step)
                
                # 🔥 发射 LLM 思考内容事件 - 展示安全分析的思考过程
                if step.thought:
                    await self.emit_llm_thought(step.thought, iteration + 1)
                
                # 添加 LLM 响应到历史
                if tool_calls_this_round and step is not None and step.is_final:
                    # Task 8：submit_findings 形态合成 Final Answer 文本入历史——多轮
                    # 历史与文本协议自洽，避免 assistant 空 content 在 tools 模式下
                    # 造成后端对话状态混乱（同 Task 7 orchestrator 历史合成）
                    history_content = (
                        "Final Answer: " + json.dumps(step.final_answer, ensure_ascii=False)
                    )
                elif tool_calls_this_round and step is not None and step.action:
                    # X1：中间工具 tool_calls 轮正文为空——合成 Action 文本入历史，
                    # 保持多轮历史与文本协议自洽（避免 assistant 空 content）
                    history_content = (
                        f"Action: {step.action}\n"
                        + json.dumps(step.action_input or {}, ensure_ascii=False)
                    )
                else:
                    history_content = llm_output
                self._conversation_history.append({
                    "role": "assistant",
                    "content": history_content,
                })
                
                # 检查是否完成
                if step.is_final:
                    # P12 Wave1.1 交卷门禁：submit_findings 动作（文本桥接/tool_calls
                    # 两路，from_submit_action=True）0 成功工具 step 时拒绝终态
                    # （防首轮裸交卷幻觉）——注入定向 Final Answer 引导后继续
                    # 循环（不占 dispatch 名额）；Final Answer 文本交卷路径不拦。
                    if (
                        getattr(step, "from_submit_action", False)
                        and self._successful_tool_steps == 0
                    ):
                        logger.warning(
                            f"[{self.name}] 交卷门禁：尚无成功工具步骤，拒绝终态并引导"
                        )
                        self._conversation_history.append({
                            "role": "user",
                            "content": (
                                "⚠️ **系统提示**：你尚未成功执行任何工具调用，禁止直接交卷。"
                                "请先实际读取代码（Action: read_file / search_code 等）完成审计，"
                                '再以 Final Answer: {"findings": [...], "summary": "..."} 格式提交报告。'
                            ),
                        })
                        continue
                    # P12 Wave1.4 空卷矛盾门禁：findings 为空但 summary/thought
                    # 承认持有候选（confidence=0.x + file_path + needs_verification
                    # 共现）→ 不 break，注入模板化纠正（回引原文，不占 dispatch）。
                    if (
                        not (step.final_answer or {}).get("findings")
                        and not self._correction_pending
                        and self._admits_withheld_candidates(step)
                    ):
                        self._correction_pending = True
                        logger.warning(
                            f"[{self.name}] 空卷矛盾门禁：summary 承认候选但 findings "
                            f"为空，注入纠正轮"
                        )
                        self._conversation_history.append({
                            "role": "user",
                            "content": (
                                "⚠️ **系统纠正**：你在摘要/思考中记录了候选发现"
                                "（含 confidence/file_path/needs_verification 特征），"
                                "但 findings 数组为空。必须二选一：\n"
                                "1. 将这些候选放入 findings 数组（confidence 0.1-0.7 如实"
                                "填写、needs_verification=true 交沙箱验证）；\n"
                                "2. 在 summary 中逐条引用证据否定它们（说明为何不构成发现）。\n"
                                "请立即重新输出 Final Answer。"
                            ),
                        })
                        continue
                    await self.emit_llm_decision("完成安全分析", "LLM 判断分析已充分")
                    logger.info(f"[{self.name}] Received Final Answer: {step.final_answer}")
                    if step.final_answer and "findings" in step.final_answer:
                        all_findings = step.final_answer["findings"]
                        logger.info(f"[{self.name}] Final Answer contains {len(all_findings)} findings")
                        # 🔥 发射每个发现的事件
                        for finding in all_findings[:5]:  # 限制数量
                            await self.emit_finding(
                                finding.get("title", "Unknown"),
                                finding.get("severity", "medium"),
                                finding.get("vulnerability_type", "other"),
                                finding.get("file_path", "")
                            )
                            # 🔥 记录洞察
                            self.add_insight(
                                f"发现 {finding.get('severity', 'medium')} 级别漏洞: {finding.get('title', 'Unknown')}"
                            )
                    else:
                        logger.warning(f"[{self.name}] Final Answer has no 'findings' key or is None: {step.final_answer}")

                    # 截断归因统一入口：json-repair 可能把半截 findings 修成部分/空
                    # findings 走 if 分支静默，故无论解析结果如何，截断轮都在此归因
                    await self._warn_truncated_final_answer(len(all_findings))

                    # 🔥 记录工作完成
                    self.record_work(f"完成安全分析，发现 {len(all_findings)} 个潜在漏洞")
                    
                    await self.emit_llm_complete(
                        f"分析完成，发现 {len(all_findings)} 个潜在漏洞",
                        self._total_tokens
                    )
                    break
                
                # 执行工具
                if step.action:
                    # 🔥 发射 LLM 动作决策事件
                    await self.emit_llm_action(step.action, step.action_input or {})
                    
                    # 🔥 循环检测：追踪工具调用失败历史
                    tool_call_key = f"{step.action}:{json.dumps(step.action_input or {}, sort_keys=True)}"
                    if not hasattr(self, '_failed_tool_calls'):
                        self._failed_tool_calls = {}
                    
                    observation = await self.execute_tool(
                        step.action,
                        step.action_input or {}
                    )
                    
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
                            observation += "3. 跳过此文件，继续分析其他文件\n"
                            observation += "4. 如果已有足够发现，直接输出 Final Answer"
                            
                            # 重置计数器但保留记录
                            self._failed_tool_calls[tool_call_key] = 0
                    else:
                        # 成功调用，重置失败计数
                        if tool_call_key in self._failed_tool_calls:
                            del self._failed_tool_calls[tool_call_key]
                        # P12 Wave1.1：交卷门禁计数（成功工具 step 供 is_final 门禁消费）
                        self._successful_tool_steps += 1
                    
                    # 🔥 工具执行后检查取消状态
                    if self.is_cancelled:
                        logger.info(f"[{self.name}] Cancelled after tool execution")
                        break
                    
                    step.observation = observation
                    
                    # 🔥 发射 LLM 观察事件
                    await self.emit_llm_observation(observation)

                    # 添加观察结果到历史（B5：超长 observation 保头尾截断，防止单条
                    # 工具输出撑爆后续每轮 prefill；完整 observation 已在 step.observation
                    # 上报 orchestrator，截断只影响对话历史）
                    try:
                        from app.services.agent.config import get_agent_config
                        obs_max_chars = int(get_agent_config().observation_history_max_chars)
                    except Exception:
                        obs_max_chars = 4000
                    obs_for_history = self._truncate_head_tail(observation, obs_max_chars)
                    self._conversation_history.append({
                        "role": "user",
                        "content": f"Observation:\n{obs_for_history}",
                    })
                else:
                    # LLM 没有选择工具，提示它继续
                    await self.emit_llm_decision("继续分析", "LLM 需要更多分析")
                    self._conversation_history.append({
                        "role": "user",
                        "content": "请继续分析。你输出了 Thought 但没有输出 Action。请**立即**选择一个工具执行，或者如果分析完成，输出 Final Answer 汇总所有发现。",
                    })
            
            # 🔥 循环结束（轮次耗尽或软停止交卷）后的总结：零发现必总结；
            # 软停止退出也补全总结（当前数据流下软停止时通常零发现，合并逻辑防御未来扩展）
            needs_summary = (not all_findings) or self._soft_stop_consumed
            if needs_summary and not self.is_cancelled and not error_message:
                all_findings, floor_report = await self._run_forced_summary(all_findings)
            
            # 处理结果
            duration_ms = int((time.time() - start_time) * 1000)
            
            # 🔥 如果被取消，返回取消结果
            if self.is_cancelled:
                await self.emit_event(
                    "info",
                    f"🛑 Analysis Agent 已取消: {len(all_findings)} 个发现, {self._iteration} 轮迭代"
                )
                return AgentResult(
                    success=False,
                    error="任务已取消",
                    data={
                        "findings": all_findings,
                        "dimension_gaps_reported": {},
                        "output_floor_violated": False,
                    },
                    iterations=self._iteration,
                    tool_calls=self._tool_calls,
                    tokens_used=self._total_tokens,
                    duration_ms=duration_ms,
                )
            
            # 🔥 如果有错误，返回失败结果
            if error_message:
                await self.emit_event(
                    "error",
                    f"❌ Analysis Agent 失败: {error_message}"
                )
                # P12 Wave1.5：崩坏退出保全——已有 ≥3 个成功工具动作时，不赌
                # 第二次 LLM（guided_json 同通道双崩已实证），确定性合成已读
                # 文件/搜索命中骨架 + failed_zero_output=true（与模型拒交的
                # floor 违规区分；8a3a713f 批1 形态：三连 charwall 后裸 error）。
                err_data: Dict[str, Any] = {
                    "findings": all_findings,
                    "dimension_gaps_reported": {},
                    "output_floor_violated": False,
                }
                if self._successful_tool_steps >= 3:
                    try:
                        err_report = self._collect_execution_report()
                    except Exception:
                        err_report = {"files_read": [], "grep_patterns": []}
                    err_data.update({
                        "files_read": err_report["files_read"],
                        "grep_patterns": err_report["grep_patterns"],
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
                        "failed_zero_output": True,
                    })
                    logger.info(
                        f"[{self.name}] 崩坏退出保全：合成骨架 "
                        f"(files_read={len(err_data['files_read'])}, "
                        f"steps={len(err_data['steps'])})"
                    )
                return AgentResult(
                    success=False,
                    error=error_message,
                    data=err_data,
                    iterations=self._iteration,
                    tool_calls=self._tool_calls,
                    tokens_used=self._total_tokens,
                    duration_ms=duration_ms,
                )
            
            # 标准化发现
            logger.info(f"[{self.name}] Standardizing {len(all_findings)} findings")
            standardized_findings = []
            for finding in all_findings:
                # 确保 finding 是字典
                if not isinstance(finding, dict):
                    logger.warning(f"Skipping invalid finding (not a dict): {finding}")
                    continue
                    
                standardized = {
                    "vulnerability_type": finding.get("vulnerability_type", "other"),
                    "severity": finding.get("severity", "medium"),
                    "title": finding.get("title", "Unknown Finding"),
                    "description": finding.get("description", ""),
                    "file_path": finding.get("file_path", ""),
                    # REQ-TH-2: LLM 数值字段源头归一化——str line_start/confidence 不得原样透传（生产 c9de9d40 崩溃根源）
                    "line_start": _to_int(finding.get("line_start") or finding.get("line", 0)) or 0,
                    "code_snippet": finding.get("code_snippet", ""),
                    "source": finding.get("source", ""),
                    "sink": finding.get("sink", ""),
                    "suggestion": finding.get("suggestion", ""),
                    "confidence": _to_float(finding.get("confidence", 0.7)) or 0.7,
                    "needs_verification": finding.get("needs_verification", True),
                }
                standardized_findings.append(standardized)
            
            await self.emit_event(
                "info",
                f"Analysis Agent 完成: {len(standardized_findings)} 个发现, {self._iteration} 轮迭代, {self._tool_calls} 次工具调用"
            )

            # 🔥 CRITICAL: Log final findings count before returning
            logger.info(f"[{self.name}] Returning {len(standardized_findings)} standardized findings")

            # 🔥 创建 TaskHandoff - 传递给 Verification Agent
            handoff = self._create_analysis_handoff(standardized_findings)

            # Task 4: 上报本轮实际执行的文件读取/搜索模式，供 orchestrator
            # 并入 _search_registry 与下一轮 CrossRoundContext（跨轮"禁止重读/禁止重复搜索"去重）
            execution_report = self._collect_execution_report()

            # Task 10：未走强制总结（主循环正常 Final Answer）时，从最终发现
            # 聚合候选维度；强制总结路径的 floor_report 已含豁免语义，直接回写
            if floor_report is None:
                reported_gaps: Dict[str, str] = {}
                for finding in standardized_findings:
                    dim = _resolve_dimension_label(finding.get("vulnerability_type"))
                    if dim:
                        reported_gaps[dim] = "candidate"
                floor_report = {
                    "dimension_gaps_reported": reported_gaps,
                    "output_floor_violated": False,
                }

            return AgentResult(
                success=True,
                data={
                    "findings": standardized_findings,
                    "dimension_gaps_reported": floor_report["dimension_gaps_reported"],
                    "output_floor_violated": floor_report["output_floor_violated"],
                    # P12 Wave1.4：空卷矛盾标记——注入过纠正轮且最终仍空 findings
                    # （供守卫/报告区分"判干净"与"自相矛盾"）
                    "contradicted_empty": bool(
                        self._correction_pending and not standardized_findings
                    ),
                    "files_read": execution_report["files_read"],
                    "grep_patterns": execution_report["grep_patterns"],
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
            )
            
        except Exception as e:
            logger.error(f"Analysis Agent failed: {e}", exc_info=True)
            return AgentResult(success=False, error=str(e))
    
    def get_conversation_history(self) -> List[Dict[str, str]]:
        """获取对话历史"""
        return self._conversation_history

    def get_steps(self) -> List[AnalysisStep]:
        """获取执行步骤"""
        return self._steps

    @staticmethod
    def _observation_succeeded(observation: Optional[str]) -> bool:
        """判定工具 observation 是否表明调用成功（files_read 饿死防护，第七章）。

        只排除"确证失败"：
        - 「⚠️ 工具执行失败」（base.execute_tool 失败帧，内含必填缺失/
          映射引导等错误明细）；
        - 「⚠️ 工具 '...' 执行超时」/「⚠️ 任务已取消」；
        - observation 以「必填参数缺失」/映射引导开头（直接返回的防御口径）。
        observation 为 None 时不判失败（合成步骤/历史兼容；生产路径
        step.observation 在 execute_tool 后必被赋值），空串视为无内容不计数。
        """
        if observation is None:
            return True
        if not isinstance(observation, str) or not observation.strip():
            return False
        if observation.startswith("⚠️ 工具执行失败"):
            return False
        if observation.startswith("⚠️ 工具 ") or observation.startswith("⚠️ 任务已取消"):
            return False
        if observation.startswith("必填参数缺失"):
            return False
        head = observation[:200]
        if "必须是 JSON 对象" in head:
            return False
        return True

    def _collect_execution_report(self) -> Dict[str, List[str]]:
        """聚合本轮实际执行过的文件读取与搜索模式，上报 orchestrator 推进跨轮去重。

        spec（fix-audit-observability-time-governance）：Analysis 完成时 data 须含
        - files_read: read_file 的 file_path 去重排序（CrossRoundContext "R1 已读文件，
          R2 禁止重读"）；
        - grep_patterns: search_code 的 keyword 去重排序（"R1 已执行搜索，R2 禁止重复"）；
          pattern 为 LLM 偶发违例（工具描述要求 keyword）的别名兜底。
        semgrep_scan 参数为 target_path/rules（p/security-audit 等固定规则集枚举），
        无"搜索模式"语义——rules 上报进跨轮提示只会污染"已执行搜索"列表，故不贡献
        （其 action_input 无 keyword/pattern 字段，自然取空被过滤）。
        全程非致命：action_input 为 None/非 dict、字段缺失/空白均跳过；任何异常按空列表上报。
        """
        files_read: set = set()
        grep_patterns: set = set()
        try:
            for step in self._steps:
                action = getattr(step, "action", None)
                action_input = getattr(step, "action_input", None)
                if not action or not isinstance(action_input, dict):
                    continue
                # 第七章防护（files_read 饿死）：只统计执行成功的调用。
                # 提取成功但执行失败（必填缺失/引导/超时/取消）时文件内容
                # 实际未取得，计入"已读"会让跨轮禁读约束拒绝重读。
                if not self._observation_succeeded(getattr(step, "observation", None)):
                    continue
                if action == "read_file":
                    path = action_input.get("file_path")
                    # 原样上报（与工具实际输入一致），仅过滤非 str/空白值
                    if isinstance(path, str) and path.strip():
                        files_read.add(path)
                elif action in ("search_code", "semgrep_scan"):
                    pattern = action_input.get("keyword") or action_input.get("pattern")
                    if isinstance(pattern, str) and pattern.strip():
                        grep_patterns.add(pattern)
        except Exception as e:
            logger.warning(
                f"[{getattr(self, 'name', 'Analysis')}] 聚合执行状态上报失败（非致命，按空列表上报）: {e}"
            )
            return {"files_read": [], "grep_patterns": []}
        return {"files_read": sorted(files_read), "grep_patterns": sorted(grep_patterns)}

    def _infer_knowledge_modules(self, config: Dict[str, Any], cross_round_context: str = "") -> List[str]:
        """根据任务配置和跨轮上下文推断需要加载的知识模块"""
        modules = []
        target_vulns = config.get("target_vulnerabilities", [])
        vuln_module_map = {
            "sql_injection": "sql_injection",
            "xss": "xss",
            "command_injection": "command_injection",
            "path_traversal": "path_traversal",
            "ssrf": "ssrf",
            "auth_bypass": "auth_bypass",
            "deserialization": "deserialization",
            "csrf": "csrf",
            "xxe": "xxe",
            "race_condition": "race_condition",
            "open_redirect": "open_redirect",
            "weak_crypto": "weak_crypto",
        }
        for vuln_type in target_vulns:
            if vuln_type in vuln_module_map:
                modules.append(vuln_module_map[vuln_type])

        if cross_round_context:
            gap_module_map = {
                "D1": "sql_injection",
                "D2": "auth_bypass",
                "D3": "auth_bypass",
                "D4": "deserialization",
                "D5": "path_traversal",
                "D6": "ssrf",
                "D7": "weak_crypto",
                "D9": "race_condition",
                "D10": "command_injection",
            }
            for dim_prefix, module_name in gap_module_map.items():
                if dim_prefix in cross_round_context and "未覆盖" in cross_round_context:
                    if module_name not in modules:
                        modules.append(module_name)

        if not modules:
            modules = ["sql_injection", "auth_bypass", "xss"]

        return modules[:5]

    def _create_analysis_handoff(self, findings: List[Dict[str, Any]]) -> TaskHandoff:
        """
        创建 Analysis Agent 的任务交接信息

        Args:
            findings: 分析发现的漏洞列表

        Returns:
            TaskHandoff 对象，供 Verification Agent 使用
        """
        # 按严重程度排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_findings = sorted(
            findings,
            key=lambda x: severity_order.get(x.get("severity", "low"), 3)
        )

        # 提取关键发现（优先高危漏洞）
        key_findings = sorted_findings[:15]

        # 构建建议行动 - 哪些漏洞需要优先验证
        suggested_actions = []
        for f in sorted_findings[:10]:
            suggested_actions.append({
                "action": "verify_vulnerability",
                "target": f.get("file_path", ""),
                "line": f.get("line_start", 0),
                "vulnerability_type": f.get("vulnerability_type", "unknown"),
                "severity": f.get("severity", "medium"),
                "priority": "high" if f.get("severity") in ["critical", "high"] else "normal",
                "reason": f.get("title", "需要验证")
            })

        # 统计漏洞类型和严重程度
        severity_counts = {}
        type_counts = {}
        for f in findings:
            sev = f.get("severity", "unknown")
            vtype = f.get("vulnerability_type", "unknown")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            type_counts[vtype] = type_counts.get(vtype, 0) + 1

        # 构建洞察
        insights = [
            f"发现 {len(findings)} 个潜在漏洞需要验证",
            f"严重程度分布: Critical={severity_counts.get('critical', 0)}, "
            f"High={severity_counts.get('high', 0)}, "
            f"Medium={severity_counts.get('medium', 0)}, "
            f"Low={severity_counts.get('low', 0)}",
        ]

        # 最常见的漏洞类型
        if type_counts:
            top_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:3]
            insights.append(f"主要漏洞类型: {', '.join([f'{t}({c})' for t, c in top_types])}")

        # 需要关注的文件
        attention_points = []
        files_with_findings = {}
        for f in findings:
            fp = f.get("file_path", "")
            if fp:
                files_with_findings[fp] = files_with_findings.get(fp, 0) + 1

        for fp, count in sorted(files_with_findings.items(), key=lambda x: x[1], reverse=True)[:10]:
            attention_points.append(f"{fp} ({count}个漏洞)")

        # 优先验证的区域 - 高危漏洞所在文件
        priority_areas = []
        for f in sorted_findings[:10]:
            if f.get("severity") in ["critical", "high"]:
                fp = f.get("file_path", "")
                if fp and fp not in priority_areas:
                    priority_areas.append(fp)

        # 上下文数据
        context_data = {
            "severity_distribution": severity_counts,
            "vulnerability_types": type_counts,
            "files_with_findings": files_with_findings,
        }

        # 构建摘要
        high_count = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
        summary = f"完成代码分析: 发现{len(findings)}个漏洞, 其中{high_count}个高危"

        return self.create_handoff(
            to_agent="verification",
            summary=summary,
            key_findings=key_findings,
            suggested_actions=suggested_actions,
            attention_points=attention_points,
            priority_areas=priority_areas,
            context_data=context_data,
        )
