"""
Agent 基类
定义 Agent 的基本接口和通用功能

核心原则：
1. LLM 是 Agent 的大脑，全程参与决策
2. Agent 之间通过 TaskHandoff 传递结构化上下文
3. 事件分为流式事件（前端展示）和持久化事件（数据库记录）
4. 支持动态Agent树和专业知识模块
5. 完整的状态管理和Agent间通信
"""

import re

from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional, AsyncGenerator, Tuple
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone
import asyncio
import json
import logging
import uuid
from bisect import bisect_left, bisect_right

from ..core.state import AgentState, AgentStatus
from ..core.registry import agent_registry
from ..core.message import message_bus, MessageType, AgentMessage
from ..agent_contract import inject_agent_contract
from ..core.circuit_breaker import get_llm_circuit
from ..core.rate_limiter import get_task_llm_rate_limiter
from ..core.errors import CircuitOpenError
# P9 稳定性簇：端点软熔断单例（throttle/record/backoff/有序收口）
from app.core.llm_endpoint_health import get_endpoint_health
# P9-1a：模块级导入（消除函数内重复导入；json_parser 仅依赖 stdlib + json_repair，
# 无循环导入风险）
from ..json_parser import AgentJsonParser

logger = logging.getLogger(__name__)


class _LLMCriticalStreamError(Exception):
    """Internal signal: critical LLM API error to record in the circuit breaker."""

    def __init__(self, error_type: str, user_message: str) -> None:
        super().__init__(f"{error_type}: {user_message}")
        self.error_type = error_type
        self.user_message = user_message


# F2 块 3：per-chunk 取消坑防堵常量（秒）。
# per-chunk wait_for 超时后，取消在飞 __anext__ fetch 后等待其收口的时限；
# 超时即放弃等待（吞取消的协程无法强制杀死），转显式 aclose 收口。
_ST_FETCH_CANCEL_SETTLE_SECONDS = 5.0
# aclose 迭代器本身的收口时限（async-generator 收尾挂起时不阻断超时处理）。
_ST_ACLOSE_TIMEOUT_SECONDS = 5.0


async def _safe_aclose_stream(iterator: Any) -> None:
    """best-effort 关闭 async 流迭代器（F2 块 3 取消坑防堵）。

    - 正常/已关闭的迭代器 aclose 立即完成（幂等）；
    - __anext__ 在飞时 async generator 的 aclose 会同步抛 RuntimeError
      （"asynchronous generator is already running"）——吞掉，等 fetch 取消
      收口后 finally 里的下一次 aclose 生效；
    - aclose 自身挂起（生成器收尾 await 死锁）时用 asyncio.wait 限时放弃，
      不阻断消费端超时/取消收口；
    - 不吞 CancelledError：自身被取消时必须传播。
    """
    try:
        aclose_task: asyncio.Task = asyncio.ensure_future(iterator.aclose())
    except Exception:
        # 迭代器没有 aclose 或已释放
        return
    try:
        done, _pending = await asyncio.wait(
            {aclose_task}, timeout=_ST_ACLOSE_TIMEOUT_SECONDS
        )
        if not done:
            aclose_task.cancel()
            logger.warning(
                "[LLM] 流迭代器 aclose 在 %ss 内未收口（生成器收尾挂起），放弃等待",
                _ST_ACLOSE_TIMEOUT_SECONDS,
            )
            return
        aclose_task.result()  # 取回结果（异常同样记录，不外抛）
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.debug("[LLM] 流迭代器 aclose 失败（非致命）", exc_info=True)


class AgentType(Enum):
    """Agent 类型"""
    ORCHESTRATOR = "orchestrator"
    RECON = "recon"
    ANALYSIS = "analysis"
    VERIFICATION = "verification"


class AgentPattern(Enum):
    """Agent 运行模式"""
    REACT = "react"                    # 反应式：思考-行动-观察循环
    PLAN_AND_EXECUTE = "plan_execute"  # 计划执行：先规划后执行


@dataclass
class AgentConfig:
    """Agent 配置"""
    name: str
    agent_type: AgentType
    pattern: AgentPattern = AgentPattern.REACT
    
    # LLM 配置
    model: Optional[str] = None
    temperature: float = 0.1
    max_tokens: int = 8192
    
    # 执行限制
    max_iterations: int = 20
    timeout_seconds: int = 600
    
    # 工具配置
    tools: List[str] = field(default_factory=list)
    
    # 系统提示词
    system_prompt: Optional[str] = None
    
    # 元数据
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentResult:
    """Agent 执行结果"""
    success: bool
    data: Any = None
    error: Optional[str] = None
    
    # 执行统计
    iterations: int = 0
    tool_calls: int = 0
    tokens_used: int = 0
    duration_ms: int = 0
    
    # 中间结果
    intermediate_steps: List[Dict[str, Any]] = field(default_factory=list)
    
    # 元数据
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    # 🔥 协作信息 - Agent 传递给下一个 Agent 的结构化信息
    handoff: Optional["TaskHandoff"] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "data": self.data,
            "error": self.error,
            "iterations": self.iterations,
            "tool_calls": self.tool_calls,
            "tokens_used": self.tokens_used,
            "duration_ms": self.duration_ms,
            "metadata": self.metadata,
            "handoff": self.handoff.to_dict() if self.handoff else None,
        }


@dataclass
class TaskHandoff:
    """
    任务交接协议 - Agent 之间传递的结构化信息
    
    设计原则：
    1. 包含足够的上下文让下一个 Agent 理解前序工作
    2. 提供明确的建议和关注点
    3. 可直接转换为 LLM 可理解的 prompt
    """
    # 基本信息
    from_agent: str
    to_agent: str
    
    # 工作摘要
    summary: str
    work_completed: List[str] = field(default_factory=list)
    
    # 关键发现和洞察
    key_findings: List[Dict[str, Any]] = field(default_factory=list)
    insights: List[str] = field(default_factory=list)
    
    # 建议和关注点
    suggested_actions: List[Dict[str, Any]] = field(default_factory=list)
    attention_points: List[str] = field(default_factory=list)
    priority_areas: List[str] = field(default_factory=list)
    
    # 上下文数据
    context_data: Dict[str, Any] = field(default_factory=dict)
    
    # 置信度
    confidence: float = 0.8
    
    # 时间戳
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "from_agent": self.from_agent,
            "to_agent": self.to_agent,
            "summary": self.summary,
            "work_completed": self.work_completed,
            "key_findings": self.key_findings,
            "insights": self.insights,
            "suggested_actions": self.suggested_actions,
            "attention_points": self.attention_points,
            "priority_areas": self.priority_areas,
            "context_data": self.context_data,
            "confidence": self.confidence,
            "timestamp": self.timestamp.isoformat(),
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskHandoff":
        return cls(
            from_agent=data.get("from_agent", ""),
            to_agent=data.get("to_agent", ""),
            summary=data.get("summary", ""),
            work_completed=data.get("work_completed", []),
            key_findings=data.get("key_findings", []),
            insights=data.get("insights", []),
            suggested_actions=data.get("suggested_actions", []),
            attention_points=data.get("attention_points", []),
            priority_areas=data.get("priority_areas", []),
            context_data=data.get("context_data", {}),
            confidence=data.get("confidence", 0.8),
        )
    
    def to_prompt_context(self) -> str:
        """
        转换为 LLM 可理解的上下文格式
        这是关键！让 LLM 能够理解前序 Agent 的工作
        """
        lines = [
            f"## 来自 {self.from_agent} Agent 的任务交接",
            "",
            f"### 工作摘要",
            self.summary,
            "",
        ]
        
        if self.work_completed:
            lines.append("### 已完成的工作")
            for work in self.work_completed:
                lines.append(f"- {work}")
            lines.append("")
        
        if self.key_findings:
            lines.append("### 关键发现")
            for i, finding in enumerate(self.key_findings[:15], 1):
                severity = finding.get("severity", "medium")
                title = finding.get("title", "Unknown")
                file_path = finding.get("file_path", "")
                lines.append(f"{i}. [{severity.upper()}] {title}")
                if file_path:
                    lines.append(f"   位置: {file_path}:{finding.get('line_start', '')}")
                if finding.get("description"):
                    lines.append(f"   描述: {finding['description'][:100]}")
            lines.append("")
        
        if self.insights:
            lines.append("### 洞察和分析")
            for insight in self.insights:
                lines.append(f"- {insight}")
            lines.append("")
        
        if self.suggested_actions:
            lines.append("### 建议的下一步行动")
            for action in self.suggested_actions:
                action_type = action.get("type", "general")
                description = action.get("description", "")
                priority = action.get("priority", "medium")
                lines.append(f"- [{priority.upper()}] {action_type}: {description}")
            lines.append("")
        
        if self.attention_points:
            lines.append("### ⚠️ 需要特别关注")
            for point in self.attention_points:
                lines.append(f"- {point}")
            lines.append("")
        
        if self.priority_areas:
            lines.append("### 优先分析区域")
            for area in self.priority_areas:
                lines.append(f"- {area}")
        
        return "\n".join(lines)


class BaseAgent(ABC):
    """
    Agent 基类
    
    核心原则：
    1. LLM 是 Agent 的大脑，全程参与决策
    2. 所有日志应该反映 LLM 的思考过程
    3. 工具调用是 LLM 的决策结果
    
    协作原则：
    1. 通过 TaskHandoff 接收前序 Agent 的上下文
    2. 执行完成后生成 TaskHandoff 传递给下一个 Agent
    3. 洞察和发现应该结构化记录
    
    动态Agent树：
    1. 支持动态创建子Agent
    2. Agent间通过消息总线通信
    3. 完整的状态管理和生命周期
    """
    
    def __init__(
        self,
        config: AgentConfig,
        llm_service,
        tools: Dict[str, Any],
        event_emitter=None,
        parent_id: Optional[str] = None,
        knowledge_modules: Optional[List[str]] = None,
        task_id: Optional[str] = None,
        llm_rate_per_minute: Optional[int] = None,
        trace_manager: Optional[Any] = None,
    ):
        """
        初始化 Agent

        Args:
            config: Agent 配置
            llm_service: LLM 服务
            tools: 可用工具字典
            event_emitter: 事件发射器
            parent_id: 父Agent ID（用于动态Agent树）
            knowledge_modules: 要加载的知识模块
            task_id: 所属 Agent 审计任务 ID（用于 task-scoped LLM 限流器隔离）
            llm_rate_per_minute: 该任务每分钟 LLM 请求次数（来自 task.agent_config 快照）
            trace_manager: 审计追踪管理器（sandbox-verification-hard-gate Task 14：
                OrchestratorAgent 创建后注入子 Agent；None=审计追踪关闭，写点静默跳过）
        """
        self.config = config
        self.config.system_prompt = inject_agent_contract(
            self.config.system_prompt,
            self.config.max_iterations,
        )
        self.llm_service = llm_service
        self.tools = tools
        self.event_emitter = event_emitter
        self.parent_id = parent_id
        self.knowledge_modules = knowledge_modules or []
        self.task_id = task_id
        self.llm_rate_per_minute = llm_rate_per_minute
        # sandbox-verification-hard-gate Task 14：审计追踪写点（工具/LLM/验证）。
        # 子 Agent 由 OrchestratorAgent 创建 trace_manager 后注入；None=静默跳过。
        self.trace_manager = trace_manager
        
        # 🔥 生成唯一ID
        self._agent_id = f"agent_{uuid.uuid4().hex[:8]}"
        
        # 🔥 增强的状态管理
        self._state = AgentState(
            agent_id=self._agent_id,
            agent_name=config.name,
            agent_type=config.agent_type.value,
            parent_id=parent_id,
            max_iterations=config.max_iterations,
            knowledge_modules=self.knowledge_modules,
        )
        
        # 运行状态（保持向后兼容）
        self._iteration = 0
        self._total_tokens = 0
        self._tool_calls = 0
        self._cancelled = False
        self._cancel_callback = None  # external cancel callback (set via set_cancel_callback)
        self._user_cancelled = False  # 用户取消独立锁存（回调命中时置位，reset_dispatch_cancel 不得清除）
        # 时间预算软停止（与取消语义分离，见 fix-audit-time-budget-2026-08）
        self._soft_stop = False
        self._soft_stop_consumed = False
        # F2 补丁③：当前 in-flight 流式 LLM 迭代器（_consume 挂、退出清）。
        # hard_interrupt_stream() 据此直接 aclose 生成器（线程桥 stop_event
        # 随之置位），供 watchdog hard-cancel 兜底；正常路径无外部调用。
        self._stream_iter: Any = None
        # LLM 输出截断标志：最近一轮 stream_llm_call 是否 finish_reason=length
        # （每轮调用开始时重置；Final Answer 解析失败路径据此归因"疑似 max_tokens 截断"）
        self._last_llm_truncated = False
        # structured-output-protocol Task 7：最近一轮流式响应的原生 tool_calls
        # （done chunk 聚合结果，None=该轮无 tool_calls；每轮调用开始时重置）
        self._last_tool_calls: Optional[List[Dict[str, Any]]] = None
        # sandbox-verification-hard-gate Task 20：最近一轮空响应形态分类
        # None=非空（或 tool_calls 轮正文空，属正常）；"reasoning_only"=finish_reason=stop
        # 但仅 reasoning 无正文（模型思考后自然停止零正文）；"truncated"=finish_reason=length
        # 正文空（reasoning 吃光输出预算）；"other"=旧协议无 kind/API 恢复等其他空响应。
        # 每轮调用开始时重置；上层空响应重试据此选 nudge 文案（见 _empty_response_nudge）
        self._last_empty_kind: Optional[str] = None
        # P9-1b：连续格式错误计数（无 "Action Input:" 标签且无标签 JSON
        # 提取失败时递增；成功解析轮归零）
        self._sub_format_retry = 0
        # P9-1b：子 Agent 收口留痕（格式卡死等 gate 观察）
        self._gate_observations: List[Dict[str, Any]] = []
        # P9 稳定性簇：degenerate 掐断/端点熔断导致的有序收口标志（仅
        # orchestrator 轮置位），收口段据此跳过 force verification 补发
        self._orderly_stopped = False

        # P11/P12：崩坏重试差异化采样档位（正向 boost；P12 F4 反向档独立
        # 计数 _f4_negative_streak，成功轮/跨调度归零）
        self._degenerate_retry_boost = 0
        self._f4_negative_streak = 0

        # 获取超时配置
        self._timeout_config = self._get_timeout_config()
        
        # 🔥 协作状态
        self._incoming_handoff: Optional[TaskHandoff] = None
        self._insights: List[str] = []  # 收集的洞察
        self._work_completed: List[str] = []  # 完成的工作记录
        
        # 🔥 是否已注册到注册表
        self._registered = False
        
        # 🔥 加载知识模块到系统提示词
        if self.knowledge_modules:
            self._load_knowledge_modules()
    
    def _register_to_registry(self, task: Optional[str] = None) -> None:
        """注册到Agent注册表（延迟注册，在run时调用）"""
        logger.debug(f"[AgentTree] _register_to_registry 被调用: {self.config.name} (id={self._agent_id}, parent={self.parent_id}, _registered={self._registered})")
        
        if self._registered:
            logger.debug(f"[AgentTree] {self.config.name} 已注册，跳过 (id={self._agent_id})")
            return
        
        logger.debug(f"[AgentTree] 正在注册 Agent: {self.config.name} (id={self._agent_id}, parent={self.parent_id})")
        
        agent_registry.register_agent(
            agent_id=self._agent_id,
            agent_name=self.config.name,
            agent_type=self.config.agent_type.value,
            task=task or self._state.task or "Initializing",
            parent_id=self.parent_id,
            agent_instance=self,
            state=self._state,
            knowledge_modules=self.knowledge_modules,
        )
        
        # 创建消息队列
        message_bus.create_queue(self._agent_id)
        self._registered = True
        
        tree = agent_registry.get_agent_tree()
        logger.debug(f"[AgentTree] Agent 注册完成: {self.config.name}, 当前树节点数: {len(tree['nodes'])}")
    
    def set_parent_id(self, parent_id: str) -> None:
        """设置父Agent ID（在调度时调用）"""
        self.parent_id = parent_id
        self._state.parent_id = parent_id
    
    def _load_knowledge_modules(self) -> None:
        """加载知识模块到系统提示词"""
        if not self.knowledge_modules:
            return

        try:
            from ..knowledge import knowledge_loader

            enhanced_prompt = knowledge_loader.build_system_prompt_with_modules(
                self.config.system_prompt or "",
                self.knowledge_modules,
            )
            self.config.system_prompt = enhanced_prompt

            logger.info(f"[{self.name}] Loaded knowledge modules: {self.knowledge_modules}")
        except Exception as e:
            logger.warning(f"Failed to load knowledge modules: {e}")

    def _get_timeout_config(self) -> Dict[str, int]:
        """
        获取超时配置（秒）

        优先级：用户配置 > 环境变量默认值

        Returns:
            包含各种超时配置的字典
        """
        from app.core.config import settings

        # 尝试从 llm_service 获取用户配置的超时值
        if hasattr(self.llm_service, 'get_agent_timeout_config'):
            return self.llm_service.get_agent_timeout_config()

        # 回退到环境变量默认值
        return {
            'llm_first_token_timeout': getattr(settings, 'LLM_FIRST_TOKEN_TIMEOUT', 120),
            'llm_stream_timeout': getattr(settings, 'LLM_STREAM_TIMEOUT', 120),
            'agent_timeout': getattr(settings, 'AGENT_TIMEOUT_SECONDS', 1800),
            'sub_agent_timeout': getattr(settings, 'SUB_AGENT_TIMEOUT_SECONDS', 600),
            'tool_timeout': getattr(settings, 'TOOL_TIMEOUT_SECONDS', 60),
        }
    
    @property
    def name(self) -> str:
        return self.config.name
    
    @property
    def agent_id(self) -> str:
        return self._agent_id
    
    @property
    def state(self) -> AgentState:
        return self._state
    
    @property
    def agent_type(self) -> AgentType:
        return self.config.agent_type
    
    # ============ Agent间消息处理 ============
    
    def check_messages(self) -> List[AgentMessage]:
        """
        检查并处理收到的消息
        
        Returns:
            未读消息列表
        """
        messages = message_bus.get_messages(
            self._agent_id,
            unread_only=True,
            mark_as_read=True,
        )
        
        for msg in messages:
            # 处理消息
            if msg.from_agent == "user":
                # 用户消息直接添加到对话历史
                self._state.add_message("user", msg.content)
            else:
                # Agent间消息使用XML格式
                self._state.add_message("user", msg.to_xml())
            
            # 如果在等待状态，恢复执行
            if self._state.is_waiting_for_input():
                self._state.resume_from_waiting()
                agent_registry.update_agent_status(self._agent_id, "running")
        
        return messages
    
    def has_pending_messages(self) -> bool:
        """检查是否有待处理的消息"""
        return message_bus.has_unread_messages(self._agent_id)
    
    def send_message_to_parent(
        self,
        content: str,
        message_type: MessageType = MessageType.INFORMATION,
    ) -> None:
        """向父Agent发送消息"""
        if self.parent_id:
            message_bus.send_message(
                from_agent=self._agent_id,
                to_agent=self.parent_id,
                content=content,
                message_type=message_type,
            )
    
    def send_message_to_agent(
        self,
        target_id: str,
        content: str,
        message_type: MessageType = MessageType.INFORMATION,
    ) -> None:
        """向指定Agent发送消息"""
        message_bus.send_message(
            from_agent=self._agent_id,
            to_agent=target_id,
            content=content,
            message_type=message_type,
        )
    
    # ============ 生命周期管理 ============
    
    def on_start(self) -> None:
        """Agent开始执行时调用"""
        self._state.start()
        agent_registry.update_agent_status(self._agent_id, "running")
    
    def on_complete(self, result: Dict[str, Any]) -> None:
        """Agent完成时调用"""
        self._state.set_completed(result)
        agent_registry.update_agent_status(self._agent_id, "completed", result)
        
        # 向父Agent报告完成
        if self.parent_id:
            message_bus.send_completion_report(
                from_agent=self._agent_id,
                to_agent=self.parent_id,
                summary=result.get("summary", "Task completed"),
                findings=result.get("findings", []),
                success=True,
            )
    
    def on_error(self, error: str) -> None:
        """Agent出错时调用"""
        self._state.set_failed(error)
        agent_registry.update_agent_status(self._agent_id, "failed", {"error": error})
    
    @abstractmethod
    async def run(self, input_data: Dict[str, Any]) -> AgentResult:
        """
        执行 Agent 任务
        
        Args:
            input_data: 输入数据
            
        Returns:
            Agent 执行结果
        """
        pass
    
    def cancel(self):
        """取消执行"""
        self._cancelled = True
        logger.info(f"[{self.name}] Cancel requested")
    
        # 🔥 外部取消检查回调
        self._cancel_callback = None

    def set_cancel_callback(self, callback) -> None:
        """设置外部取消检查回调"""
        self._cancel_callback = callback

    def reset_dispatch_cancel(self) -> None:
        """清除仅由调度超时/内部清理造成的取消锁存。

        子 Agent 实例跨 dispatch 复用；调度超时清理会调用 cancel() 单向锁存，
        不复位则同类型 Agent 的补发调度全部瞬间"任务已取消"。
        用户取消不得被洗掉：复判回调为真直接保留；回调即使事后被清空
        （既有 cancel() 会清 _cancel_callback），_user_cancelled 锁存仍在。
        只清 _cancelled（超时/内部锁存），永远不动 _user_cancelled。
        """
        if getattr(self, "_cancel_callback", None) and self._cancel_callback():
            logger.info(f"[{self.name}] reset_dispatch_cancel skipped: user cancel active")
            return
        self._cancelled = False

    def request_soft_stop(self) -> None:
        """请求软停止：任务时间预算将尽时交卷，与取消语义分离。

        置位不改变 is_cancelled、不阻断 LLM 调用与工具执行。
        _soft_stop_consumed 置位后保持 True（跨 dispatch 表达"曾软停止过"，
        供 analysis 强制总结条件判定），重新 request 仅重武装 _soft_stop。
        """
        self._soft_stop = True

    @property
    def is_soft_stopped(self) -> bool:
        return getattr(self, "_soft_stop", False)

    def consume_soft_stop(self) -> bool:
        """一次性消费软停止信号；返回本次是否处于软停止状态。"""
        if not getattr(self, "_soft_stop", False):
            return False
        self._soft_stop = False
        self._soft_stop_consumed = True
        return True

    async def hard_interrupt_stream(self) -> None:
        """强制关闭 in-flight 流式 LLM 迭代器（F2 补丁③，watchdog 兜底调用）。

        与 cancel() 的协作标志语义互补：cancel() 只置标志、靠 await 点抛
        CancelledError 逐层传播；本方法直接 aclose 当前 _consume 挂在
        self._stream_iter 上的 async generator——线程桥（sync_stream_bridge）
        收到 aclose 后 finally 置 stop_event，工作线程在下个 chunk 边界退出；
        普通 async 流收到 GeneratorExit 立即收口。

        限制：__anext__ 在飞时 async generator 的 aclose 同步抛 RuntimeError
        （"already running"），由 _safe_aclose_stream 吞掉——此时取消信号
        才是可靠解堵手段（watchdog 顺序：先 cancel run_task 再调本方法，
        待 fetch 收口后 aclose 生效）。best-effort，任何异常不外抛。
        """
        iterator = getattr(self, "_stream_iter", None)
        if iterator is not None:
            await _safe_aclose_stream(iterator)

    def _get_llm_rate_limiter(self):
        """获取 LLM 限流器。

        优先返回 task-scoped 限流器（按 task_id 隔离，RPM 来自任务快照）；
        无 task_id 时退化为全局 get_llm_rate_limiter()（用于独立测试等场景）。
        """
        if self.task_id:
            return get_task_llm_rate_limiter(self.task_id, self.llm_rate_per_minute or 60)
        from ..core.rate_limiter import get_llm_rate_limiter

        return get_llm_rate_limiter()

    @property
    def is_cancelled(self) -> bool:
        """检查是否已取消（内部锁存 + 用户取消锁存 + 外部回调）。

        防御式读取：手工构造（未走完整 __init__）的实例同样适用。
        """
        if getattr(self, "_user_cancelled", False) or getattr(self, "_cancelled", False):
            return True
        # 检查外部回调：命中视为用户取消，独立锁存（reset_dispatch_cancel 不得清除）
        callback = getattr(self, "_cancel_callback", None)
        if callback and callback():
            self._user_cancelled = True
            self._cancelled = True
            logger.info(f"[{self.name}] Detected cancellation from callback")
            return True
        return False

    def _check_token_budget_exceeded(self, budget: int | None = None) -> bool:
        """P1: 检查累计 token 是否超过预算（BaseAgent 通用，orchestrator/子 agent 复用）。

        Args:
            budget: 显式预算值（用于测试）；None 时从 get_agent_config() 读取。
        budget<=0 视为未启用门禁。orchestrator 聚合 _total_tokens + _sub_agent_total_tokens；
        子 agent 仅有 _total_tokens（_sub_agent_total_tokens 不存在时按 0）。
        """
        if budget is None:
            from app.services.agent.config import get_agent_config
            budget = get_agent_config().token_budget
        if not budget or budget <= 0:
            return False
        sub = getattr(self, "_sub_agent_total_tokens", 0)
        total = self._total_tokens + sub
        return total >= budget

    @staticmethod
    def _truncate_head_tail(text: str, max_chars: int) -> str:
        """单条文本写入 conversation_history 前的保头尾截断（B5：verification/analysis 共享）。

        超长时保留头部 1500 + 尾部 1500 字符，中间以省略标注替换：PoC/工具输出的铁证标记
        （退出码/VULNERABILITY_CONFIRMED）通常在尾部，保尾防丢证据；头部保留命令/目标上下文。
        max_chars 为总长阈值，len(text) <= max_chars 时原样返回。

        防御：max_chars 配置过小（< 3000+标注空间）时按 budget=max(max_chars-200, 200)
        收缩头尾，避免 omitted 为负/内容重复。
        """
        text = str(text or "")
        if len(text) <= max_chars:
            return text
        head, tail = 1500, 1500
        budget = max(max_chars - 200, 200)
        if head + tail > budget:
            head = tail = budget // 2
        omitted = max(len(text) - head - tail, 0)
        return (
            text[:head]
            + f"\n...[observation truncated: {omitted} chars omitted]...\n"
            + text[-tail:]
        )

    # ============ 协作方法 ============
    
    def receive_handoff(self, handoff: TaskHandoff):
        """
        接收来自前序 Agent 的任务交接
        
        Args:
            handoff: 任务交接对象
        """
        self._incoming_handoff = handoff
        logger.info(
            f"[{self.name}] Received handoff from {handoff.from_agent}: "
            f"{handoff.summary[:50]}..."
        )
    
    def get_handoff_context(self) -> str:
        """
        获取交接上下文（用于构建 LLM prompt）
        
        Returns:
            格式化的上下文字符串
        """
        if not self._incoming_handoff:
            return ""
        return self._incoming_handoff.to_prompt_context()
    
    def add_insight(self, insight: str):
        """记录洞察"""
        self._insights.append(insight)
    
    def record_work(self, work: str):
        """记录完成的工作"""
        self._work_completed.append(work)
    
    def create_handoff(
        self,
        to_agent: str,
        summary: str,
        key_findings: List[Dict[str, Any]] = None,
        suggested_actions: List[Dict[str, Any]] = None,
        attention_points: List[str] = None,
        priority_areas: List[str] = None,
        context_data: Dict[str, Any] = None,
    ) -> TaskHandoff:
        """
        创建任务交接
        
        Args:
            to_agent: 目标 Agent
            summary: 工作摘要
            key_findings: 关键发现
            suggested_actions: 建议的行动
            attention_points: 需要关注的点
            priority_areas: 优先分析区域
            context_data: 上下文数据
            
        Returns:
            TaskHandoff 对象
        """
        return TaskHandoff(
            from_agent=self.name,
            to_agent=to_agent,
            summary=summary,
            work_completed=self._work_completed.copy(),
            key_findings=key_findings or [],
            insights=self._insights.copy(),
            suggested_actions=suggested_actions or [],
            attention_points=attention_points or [],
            priority_areas=priority_areas or [],
            context_data=context_data or {},
        )
    
    def build_prompt_with_handoff(self, base_prompt: str) -> str:
        """
        构建包含交接上下文的 prompt
        
        Args:
            base_prompt: 基础 prompt
            
        Returns:
            增强后的 prompt
        """
        handoff_context = self.get_handoff_context()
        if not handoff_context:
            return base_prompt
        
        return f"""{base_prompt}

---
## 前序 Agent 交接信息

{handoff_context}

---
请基于以上来自前序 Agent 的信息，结合你的专业能力开展工作。
"""
    
    # ============ 核心事件发射方法 ============
    
    async def emit_event(
        self,
        event_type: str,
        message: str,
        **kwargs
    ):
        """发射事件"""
        if self.event_emitter:
            from ..event_manager import AgentEventData
            
            # 准备 metadata
            metadata = kwargs.get("metadata", {}) or {}
            if "agent_name" not in metadata:
                metadata["agent_name"] = self.name
            
            # 分离已知字段和未知字段
            known_fields = {
                "phase", "tool_name", "tool_input", "tool_output", 
                "tool_duration_ms", "finding_id", "tokens_used"
            }
            
            event_kwargs = {}
            for k, v in kwargs.items():
                if k in known_fields:
                    event_kwargs[k] = v
                elif k != "metadata":
                    # 将未知字段放入 metadata
                    metadata[k] = v
            
            await self.event_emitter.emit(AgentEventData(
                event_type=event_type,
                message=message,
                metadata=metadata,
                **event_kwargs
            ))
    
    # ============ LLM 思考相关事件 ============
    
    async def emit_thinking(self, message: str):
        """发射 LLM 思考事件"""
        await self.emit_event("thinking", message)
    
    async def emit_llm_start(self, iteration: int):
        """发射 LLM 开始思考事件"""
        await self.emit_event(
            "llm_start",
            f"[{self.name}] 第 {iteration} 轮迭代开始",
            metadata={"iteration": iteration}
        )
    
    async def emit_llm_thought(self, thought: str, iteration: int):
        """发射 LLM 思考内容事件 - 这是核心！展示 LLM 在想什么"""
        # 截断过长的思考内容
        display_thought = thought[:500] + "..." if len(thought) > 500 else thought
        await self.emit_event(
            "llm_thought",
            f"[{self.name}] 思考: {display_thought}",
            metadata={
                "thought": thought,
                "iteration": iteration,
            }
        )
    
    async def emit_thinking_start(self):
        """发射开始思考事件（流式输出用）"""
        await self.emit_event("thinking_start", "开始思考...")
    
    async def emit_thinking_token(self, token: str, accumulated: str):
        """发射思考 token 事件（流式输出用）"""
        await self.emit_event(
            "thinking_token",
            "",  # 不需要 message，前端从 metadata 获取
            metadata={
                "token": token,
                "accumulated": accumulated,
            }
        )

    async def emit_content_token(self, token: str, accumulated_content: str):
        """发射正文 token 事件（流式输出用）

        structured-output-protocol Task 4：kind="content" 的 chunk 走此事件，
        与思考流（thinking_token）在事件层分离；metadata 形态与
        emit_thinking_token 一致（token=增量，accumulated=正文通道累计全文）。
        """
        await self.emit_event(
            "content_token",
            "",  # 不需要 message，前端从 metadata 获取
            metadata={
                "token": token,
                "accumulated": accumulated_content,
            }
        )

    async def emit_content_end(self, full_content: str):
        """发射正文流结束事件（流式输出用）

        与 thinking_end 对称：携带正文全文 accumulated，落库供 SSE 重连/历史
        回放校准（content_token 高频不落库、队列满可丢弃，前端实时流以
        metadata.accumulated 全文更新，此事件为最终兜底）。

        P9 观测性：tokens_used 写当轮 usage（事件级口径，非任务累计；
        degenerate 轮写 0），经 emit_event 已知字段透传到 AgentEventData。
        """
        await self.emit_event(
            "content_end",
            "正文输出完成",
            metadata={"accumulated": full_content},
            tokens_used=self._round_tokens_for_event(),
        )

    async def emit_thinking_end(self, full_response: str):
        """发射思考结束事件（流式输出用）"""
        await self.emit_event(
            "thinking_end",
            "思考完成",
            metadata={"accumulated": full_response}
        )
    
    async def emit_llm_decision(self, decision: str, reason: str = ""):
        """发射 LLM 决策事件 - 展示 LLM 做了什么决定"""
        await self.emit_event(
            "llm_decision",
            f"[{self.name}] 决策: {decision}" + (f" ({reason})" if reason else ""),
            metadata={
                "decision": decision,
                "reason": reason,
            }
        )
    
    async def emit_llm_complete(self, result_summary: str, tokens_used: int):
        """发射 LLM 完成事件。

        P9 观测性：消息/metadata 的 tokens_used 保留任务累计口径；
        事件级 tokens_used 列写当轮 usage（_last_round_usage 快照，
        degenerate 轮 0）——部署日事件数据口径阶跃见方案第七章。
        """
        await self.emit_event(
            "llm_complete",
            f"[{self.name}] 完成: {result_summary} (消耗 {tokens_used} tokens)",
            metadata={
                "tokens_used": tokens_used,
            },
            tokens_used=self._round_tokens_for_event(),
        )
    
    async def emit_llm_action(self, action: str, action_input: Dict):
        """发射 LLM 动作决策事件"""
        await self.emit_event(
            "llm_action",
            f"[{self.name}] 执行动作: {action}",
            metadata={
                "action": action,
                "action_input": action_input,
            }
        )
    
    async def emit_llm_observation(self, observation: str):
        """发射 LLM 观察事件"""
        # 截断过长的观察结果
        display_obs = observation[:300] + "..." if len(observation) > 300 else observation
        await self.emit_event(
            "llm_observation",
            f"[{self.name}] 观察结果: {display_obs}",
            metadata={
                "observation": observation[:2000],  # 限制存储长度
            }
        )
    
    # ============ 工具调用相关事件 ============
    
    async def emit_tool_call(self, tool_name: str, tool_input: Dict):
        """发射工具调用事件"""
        await self.emit_event(
            "tool_call",
            f"[{self.name}] 调用工具: {tool_name}",
            tool_name=tool_name,
            tool_input=tool_input,
        )
    
    async def emit_tool_result(self, tool_name: str, result: str, duration_ms: int):
        """发射工具结果事件"""
        # 🔥 修复：确保 result 不为 None，避免显示 "None" 字符串
        safe_result = result if result and result != "None" else ""
        tool_output_dict = {"result": safe_result[:50000] if safe_result else ""}  # 上限50000，与沙箱源头对齐
        await self.emit_event(
            "tool_result",
            f"[{self.name}] 工具 {tool_name} 完成 ({duration_ms}ms)",
            tool_name=tool_name,
            tool_output=tool_output_dict,
            tool_duration_ms=duration_ms,
        )
    
    # ============ 发现相关事件 ============

    async def emit_finding(self, title: str, severity: str, vuln_type: str, file_path: str = "", is_verified: bool = False):
        """发射漏洞发现事件"""
        import uuid
        finding_id = str(uuid.uuid4())

        # 🔥 使用 EventManager.emit_finding 发送正确的事件类型
        if self.event_emitter and hasattr(self.event_emitter, 'emit_finding'):
            await self.event_emitter.emit_finding(
                finding_id=finding_id,
                title=title,
                severity=severity,
                vulnerability_type=vuln_type,
                is_verified=is_verified,
            )
        else:
            # 回退：使用通用事件发射
            severity_emoji = {
                "critical": "🔴",
                "high": "🟠",
                "medium": "🟡",
                "low": "🟢",
            }.get(severity.lower(), "⚪")

            event_type = "finding_verified" if is_verified else "finding_new"
            await self.emit_event(
                event_type,
                f"{severity_emoji} [{self.name}] 发现漏洞: [{severity.upper()}] {title}\n   类型: {vuln_type}\n   位置: {file_path}",
                metadata={
                    "id": finding_id,
                    "title": title,
                    "severity": severity,
                    "vulnerability_type": vuln_type,
                    "file_path": file_path,
                    "is_verified": is_verified,
                }
            )
    
    # ============ 通用工具方法 ============
    
    async def call_tool(self, tool_name: str, **kwargs) -> Any:
        """
        调用工具
        
        Args:
            tool_name: 工具名称
            **kwargs: 工具参数
            
        Returns:
            工具执行结果
        """
        tool = self.tools.get(tool_name)
        if not tool:
            logger.warning(f"Tool not found: {tool_name}")
            return None
        
        self._tool_calls += 1
        await self.emit_tool_call(tool_name, kwargs)
        
        import time
        start = time.time()
        
        result = await tool.execute(**kwargs)
        
        duration_ms = int((time.time() - start) * 1000)
        await self.emit_tool_result(tool_name, str(result.data), duration_ms)
        
        return result
    
    async def call_llm(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict]] = None,
    ) -> Dict[str, Any]:
        """
        调用 LLM
        
        Args:
            messages: 消息列表
            tools: 可用工具描述

        Returns:
            LLM 响应
        """
        self._iteration += 1

        try:
            # 🔥 不传递 temperature 和 max_tokens，让 LLMService 使用用户配置
            response = await self.llm_service.chat_completion(
                messages=messages,
                tools=tools,
            )

            if response.get("usage"):
                self._total_tokens += response["usage"].get("total_tokens", 0)

            return response

        except Exception as e:
            logger.error(f"LLM call failed: {e}")
            raise
    
    def get_tool_descriptions(self) -> List[Dict[str, Any]]:
        """获取工具描述（用于 LLM）"""
        descriptions = []
        
        for name, tool in self.tools.items():
            if name.startswith("_"):
                continue
            
            desc = {
                "type": "function",
                "function": {
                    "name": name,
                    "description": tool.description,
                }
            }
            
            # 添加参数 schema
            if hasattr(tool, 'args_schema') and tool.args_schema:
                desc["function"]["parameters"] = tool.args_schema.schema()
            
            descriptions.append(desc)
        
        return descriptions
    
    def get_stats(self) -> Dict[str, Any]:
        """获取执行统计"""
        return {
            "agent": self.name,
            "type": self.agent_type.value,
            "iterations": self._iteration,
            "tool_calls": self._tool_calls,
            "tokens_used": self._total_tokens,
        }
    
    # ============ Memory Compression ============
    
    def compress_messages_if_needed(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int = 100000,
    ) -> List[Dict[str, str]]:
        """
        如果消息历史过长，自动压缩
        
        Args:
            messages: 消息列表
            max_tokens: 最大token数
            
        Returns:
            压缩后的消息列表
        """
        from ...llm.memory_compressor import MemoryCompressor
        
        compressor = MemoryCompressor(max_total_tokens=max_tokens)
        
        if compressor.should_compress(messages):
            logger.info(f"[{self.name}] Compressing conversation history...")
            compressed = compressor.compress_history(messages)
            logger.info(f"[{self.name}] Compressed {len(messages)} -> {len(compressed)} messages")
            return compressed
        
        return messages
    
    # ============ 统一的流式 LLM 调用 ============

    @staticmethod
    def _thinking_override_for(agent_type: Any) -> Optional[Dict[str, Any]]:
        """思考策略（2026-09-29 根治）：任何 agent 均不静默请求开思考。

        分析矩阵（选项 a，2026-09-27）已被移除——生产实证（任务 c6d6cd09 /
        327b6430）recon/analysis/verification 强制 enable_thinking=True 后，
        SGLang 部署的 Qwen3_5 魔改权重思考流 8192 tokens 仍不收敛、正文 0 字、
        finish_reason=length：三轮子 Agent 全空响应回退，0 finding。
        对照实验证实 enable_thinking=False 时正文完整、自然停。

        思考开关单一真相源 = 全局环境变量（默认关；adapter 注入层见
        litellm_adapter._build_outbound_params，tests/llm/test_thinking_off_guard.py）。
        本方法保留为兼容占位——任何 agent_type（含 str 形态）恒返回 None。
        """
        return None

    async def stream_llm_call(
        self,
        messages: List[Dict[str, str]],
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        auto_compress: bool = True,
        tools: Optional[List[Dict[str, Any]]] = None,
        response_format: Optional[Dict[str, Any]] = None,
        extra_params: Optional[Dict[str, Any]] = None,
        _last_ditch: bool = False,
    ) -> Tuple[str, int]:
        # R-C2（2026-09-26）：差异化关思考——Verification 深度验证任务保留思考。
        # 全局 LLM_DISABLE_THINKING 下 verification 会"秒停空转"（生产实证：
        # 2 秒/轮连环 Empty 44 连发，无沙箱证据 → 门禁拒绝 → completed_with_gaps
        # 降级收口）。按 agent 类型集中注入：verification 显式请求开思考，adapter
        # setdefault 语义保证覆盖全局注入的 False；其余 agent 维持全局关思考。
        if extra_params is None:
            extra_params = self._thinking_override_for(
                getattr(self.config, "agent_type", None)
            )
        # P11：崩坏重试差异化采样——崩坏（F1-F4 命中）后的重试请求临时注入
        # rp 增量（+0.15×boost，封顶 +0.45），打破「同 prompt 确定性再崩」的
        # 连续簇（P10 spike 实证 59% 崩坏聚集于此；fp8 权重漂移对相同输入复现
        # 相同崩坏，采样扰动是唯一低成本破局手段）。请求级 extra_params 优先
        # 于 config（adapter setdefault 语义），成功轮归零后自然恢复用户配置。
        _boost = getattr(self, "_degenerate_retry_boost", 0)
        _f4neg = getattr(self, "_f4_negative_streak", 0)
        if _boost or _f4neg:
            _base_rp = getattr(self.config, "repetition_penalty", None)
            if _base_rp is None:
                from app.core.config import settings

                _base_rp = settings.LLM_REPETITION_PENALTY
            extra_params = dict(extra_params or {})
            # P12 Wave3：F4 反向档（-0.05×streak）优先于正向 boost
            _delta = -0.05 * _f4neg if _f4neg else 0.15 * _boost
            extra_params["repetition_penalty"] = round(
                float(_base_rp) + _delta, 3
            )
            logger.info(
                f"[{self.name}] 崩坏重试差异化采样: "
                f"repetition_penalty={extra_params['repetition_penalty']} "
                f"(boost={_boost}, f4_streak={_f4neg})"
            )
        """
        统一的流式 LLM 调用方法

        所有 Agent 共用此方法，避免重复代码

        Args:
            messages: 消息列表
            temperature: 温度（None 时使用用户配置）
            max_tokens: 最大 token 数（None 时使用用户配置）
            auto_compress: 是否自动压缩过长的消息历史
            tools: OpenAI function-calling 工具定义（structured-output-protocol
                Task 7；None=不传，走 ReAct 文本协议）。响应为 tool_calls 形态时
                聚合结果落到 self._last_tool_calls（每轮重置），供调用方分发
            response_format: guided json_schema 约束（structured-output-protocol
                Task 8；None=不传）。仅用于纯 JSON 一次性输出轮（如 Analysis
                强制总结轮）；中间 ReAct 轮/工具轮不得注入

        Returns:
            (完整响应内容, token数量)
        """
        # 🔥 自动压缩过长的消息历史
        if auto_compress:
            messages = self.compress_messages_if_needed(messages)

        # W1（分阶段 max_tokens）：调用方未显式指定输出预算时，按 Agent 类型
        # 注入差异化默认——orchestrator/recon 2048 短决策防长输出漂移，
        # analysis/verification 8192 给报告/验证结论留空间；未知类型无映射
        # （None）时保持 None，由 LLMService 回退用户全局 llmMaxTokens。
        # 显式传参（如 analysis 强制总结轮 32768）优先，绝不覆盖。
        if max_tokens is None:
            from app.services.agent.config import get_agent_type_config
            max_tokens = get_agent_type_config(self.config.agent_type.value).max_tokens

        accumulated = ""
        # structured-output-protocol Task 4：思考/正文通道各自累计。
        # accumulated_content 仅正文（返回值/Final Answer 解析视角），
        # accumulated_reasoning 仅思考（thinking_end 收尾视角）；
        # accumulated 保留为拼接/兼容视角（旧后端无 kind 时的全文、error/timeout 兜底）。
        accumulated_content = ""
        accumulated_reasoning = ""
        # 本轮流是否为新协议（chunk 带 kind）：决定 end 事件语义；
        # content_emitted：本轮是否发射过正文 token（决定是否发 content_end）。
        stream_has_kind = False
        content_emitted = False
        total_tokens = 0
        # Task 14：prompt/completion token 拆分（done chunk usage 携带），供 trace 落账
        prompt_tokens = 0
        completion_tokens = 0
        # Task 14：本轮 LLM 调用计时（trace duration_ms；取消提前 return 不记账）
        import time
        llm_start = time.monotonic()
        # 每轮调用开始时重置截断标志（仅反映"最近一轮"是否被 length 截断）
        self._last_llm_truncated = False
        # P5-3：本轮 usage 快照（供空响应止损归因——usage 全 0 = 疑似过载）
        self._last_round_usage = None
        # P10 终审 Fix-1：本轮请求侧 prompt token 本地估算槽（轮启动
        # 挂点写入；崩坏在 done 前掐断、端点 usage 不可得时的核账凭证）
        self._last_round_est_prompt_tokens = None
        # 本轮是否发生过最后一搏（I2：决定外层是否跳过 trace 记账）
        ditch_happened = False
        # Task 20：每轮重置空响应形态（与截断标志同生命周期）
        self._last_empty_kind = None
        # Task 7：每轮重置 tool_calls 暴露槽（done chunk 聚合结果写入）
        self._last_tool_calls = None
        # P10 步骤 2a：每轮重置 F2 节流游标——上轮残留（>新轮长度）会使
        # 「len(text) - _deg_last_loop_check >= 间隔」恒假，新轮短循环完全
        # 不跑 F2（跨轮失明实证：stale=1500 时 198 字符循环漏检）。
        self._deg_last_loop_check = 0
        # P10 终审 Fix-1：轮启动处记录请求侧 prompt token 本地估算。
        # 挂点选在此（messages 已经 auto_compress 收口、reset 块之后）：
        # 此时 messages 即实际发出规模。本地估算口径，非端点计费值；
        # 与掐断时对 accumulated 现算的 completion 估算共同构成崩坏轮
        # 浪费核账凭证（端点 usage 仅 done/error 写入，崩坏在其前掐断）。
        self._last_round_est_prompt_tokens = self._estimate_prompt_tokens(
            messages
        )

        # 🔥 在开始 LLM 调用前检查取消
        if self.is_cancelled:
            logger.info(f"[{self.name}] Cancelled before LLM call")
            return "", 0

        logger.info(f"[{self.name}] 🚀 Starting stream_llm_call, emitting thinking_start...")
        await self.emit_thinking_start()
        logger.info(f"[{self.name}] ✅ thinking_start emitted, starting LLM stream...")

        async def _consume() -> Tuple[str, int]:
            nonlocal accumulated, accumulated_content, accumulated_reasoning
            nonlocal stream_has_kind, content_emitted, total_tokens
            nonlocal prompt_tokens, completion_tokens
            # 获取流式迭代器（传入 None 时使用用户配置）。
            # R-C2 兼容性：extra_params 仅在非 None 时透传——None 不出现在调用
            # 签名里（等价 chat_completion_stream 的默认值），保持既有 mock 断言
            # 与调用形态兼容（存量测试对调用参数做精确匹配）。
            stream_kwargs: Dict[str, Any] = dict(
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                tools=tools,
                response_format=response_format,
            )
            if extra_params is not None:
                stream_kwargs["extra_params"] = extra_params
            stream = self.llm_service.chat_completion_stream(**stream_kwargs)
            # 兼容不同版本的 python async generator
            iterator = stream.__aiter__()
            # F2 补丁③：挂 self 供 hard_interrupt_stream（watchdog 兜底）强制关闭
            self._stream_iter = iterator

            import time
            first_token_received = False
            last_activity = time.time()
            fetch_task: Optional[asyncio.Task] = None

            try:
                while True:
                    # 检查取消
                    if self.is_cancelled:
                        logger.info(f"[{self.name}] Cancelled during LLM streaming loop")
                        break

                    try:
                        # 🔥 使用用户配置的超时时间
                        # 第一个 token 使用首Token超时，后续 token 使用流式超时
                        first_token_timeout = float(self._timeout_config.get('llm_first_token_timeout', 30))
                        stream_timeout = float(self._timeout_config.get('llm_stream_timeout', 60))
                        timeout = first_token_timeout if not first_token_received else stream_timeout

                        # F2 块 3（Py3.12 wait_for 取消坑）：wait_for 直接包裹
                        # iterator.__anext__() 时，若 async-generator 吞掉超时
                        # 取消（__anext__ 内 except CancelledError 后 return/
                        # continue），TimeoutError 会丢失（实测：吞后 return 时
                        # wait_for 折成 StopAsyncIteration 被误判正常结束；吞后
                        # 继续时迟到 chunk 被当成功返回）。用 shield 保证超时控制
                        # 权必回消费端；超时后在 except TimeoutError 显式取消在飞
                        # fetch 并 aclose 生成器（线程桥 stop_event 随之置位）。
                        fetch_task = asyncio.ensure_future(iterator.__anext__())
                        chunk = await asyncio.wait_for(
                            asyncio.shield(fetch_task), timeout=timeout
                        )

                        last_activity = time.time()
                    
                        if chunk["type"] == "token":
                            first_token_received = True
                            token = chunk["content"]
                            # structured-output-protocol Task 4：按 chunk kind 分流。
                            # adapter（Task 3）对 reasoning_content/content 两个独立通道
                            # 分别 yield 并带 accumulated_content/accumulated_reasoning 累计键；
                            # 旧后端/NATIVE_ONLY 伪流式 chunk 无 kind，保持全量走思考流（兼容）。
                            kind = chunk.get("kind")
                            # 拼接累计键（新协议=思考+正文按序拼接，旧后端=全文）：
                            # 必须在分支发射前读取——旧路径思考流的 accumulated 即此值；
                            # 新路径它只作 error/timeout 兜底返回值（done 时被 content 覆盖）
                            if "accumulated" in chunk:
                                accumulated = chunk["accumulated"]
                            if kind == "reasoning":
                                stream_has_kind = True
                                # 信任 adapter 的通道累计键（同旧逻辑信任 accumulated），缺失则自拼
                                if "accumulated_reasoning" in chunk:
                                    accumulated_reasoning = chunk["accumulated_reasoning"]
                                else:
                                    accumulated_reasoning += token
                                await self.emit_thinking_token(token, accumulated_reasoning)
                            elif kind == "content":
                                stream_has_kind = True
                                content_emitted = True
                                if "accumulated_content" in chunk:
                                    accumulated_content = chunk["accumulated_content"]
                                else:
                                    accumulated_content += token
                                await self.emit_content_token(token, accumulated_content)
                            else:
                                # 无 kind（旧后端/伪流式）：全部走思考流，行为同 Task 4 前
                                if not accumulated and token:
                                    accumulated += token  # adapter 未返回 accumulated 时的 fallback
                                await self.emit_thinking_token(token, accumulated)

                            # 🔥 CRITICAL: 让出控制权给事件循环，让 SSE 有机会发送事件
                            await asyncio.sleep(0)

                            # L2：崩坏萌芽检测（每 chunk 后毫秒级尾部窗口检查）——
                            # 字符墙/循环刚萌芽即掐断本轮：丢弃全部内容走"无效轮"
                            # 静默重试（nudge/止损），崩坏文本不对用户固化展示。
                            # P10 步骤 0：检测器返回形态枚举（F1-F4/None）。
                            degeneracy = self._detect_output_degeneracy(accumulated)
                            if degeneracy:
                                logger.warning(
                                    f"[{self.name}] Degenerate output detected "
                                    f"({degeneracy}), discarding round for retry"
                                )
                                self._last_empty_kind = "degenerate"
                                # P9 D6：degenerate 丢弃可见化——补前端 warning
                                # （文案含「崩坏」，不含「空响应」/「静默」）
                                try:
                                    await self.emit_event(
                                        "warning",
                                        "LLM 输出崩坏（charwall/loop），本轮内容丢弃并重试",
                                    )
                                except Exception:
                                    logger.debug(
                                        f"[{self.name}] degenerate warning emit failed",
                                        exc_info=True,
                                    )
                                # P9：有序收口标志（仅 orchestrator 轮）
                                self._note_orderly_stop()
                                # P10 步骤 0：崩坏样本留存必须在三累计变量置空
                                # 之前完成（崩坏全文唯一在内存存活的窗口）；
                                # 独立诊断通道，不进 SSE/前端/报告/audit_trace。
                                await self._persist_degenerate_sample(
                                    degeneracy, accumulated
                                )
                                # P12 Wave1.3（降级语义）：交卷标记轮整轮丢弃 +
                                # 计数留痕（salvage 管线按 spike 闸门降级不启用；
                                # 铁律不变——崩坏原文不进 SSE/前端/报告）。
                                if self._has_submit_marker(accumulated):
                                    self._degenerate_submit_marker_dropped = (
                                        getattr(
                                            self,
                                            "_degenerate_submit_marker_dropped",
                                            0,
                                        ) + 1
                                    )
                                    logger.warning(
                                        f"[{self.name}] 崩坏轮含交卷协议标记，整轮"
                                        f"丢弃（salvage 降级不启用；累计 "
                                        f"{self._degenerate_submit_marker_dropped} 次）"
                                    )
                                # P12 Wave3：崩坏浪费核账——est. token 累计
                                # （_persist_degenerate_sample 已算 est；此处
                                # 独立累加供 orchestrator 收口写 observations）。
                                try:
                                    _est = self._estimate_token_count(accumulated)
                                    self._degenerate_waste_est = (
                                        getattr(self, "_degenerate_waste_est", 0) + _est
                                    )
                                except Exception:
                                    pass
                                # P11：崩坏后递增差异化采样档位（封顶 3），供
                                # 下一轮重试请求注入 rp 增量；成功轮归零。
                                # P12 Wave3（裁决⑩）：F4 标点漂移的高 rp 反向
                                # 激励修正——开关开启时 F4 走负向档（-0.05×
                                # streak），默认关（灰度）。
                                from app.core.config import settings as _settings

                                if degeneracy == "F4" and getattr(
                                    _settings, "LLM_DEGENERATE_F4_REVERSE_BOOST", False
                                ):
                                    self._f4_negative_streak = min(
                                        getattr(self, "_f4_negative_streak", 0) + 1, 3
                                    )
                                else:
                                    self._degenerate_retry_boost = min(
                                        getattr(self, "_degenerate_retry_boost", 0) + 1,
                                        3,
                                    )
                                accumulated = ""
                                accumulated_content = ""
                                accumulated_reasoning = ""
                                self._last_tool_calls = None
                                break

                        elif chunk["type"] == "done":
                            # Task 3 语义：done.content 仅正文（旧后端/伪流式无 reasoning 键，
                            # content 即全文）；新协议 done 另带 reasoning 仅思考累计。
                            accumulated = chunk["content"]
                            if "reasoning" in chunk:
                                stream_has_kind = True
                                accumulated_content = chunk["content"]
                                accumulated_reasoning = chunk["reasoning"]
                            # Task 7：原生 tool_calls 聚合结果（adapter done 块携带）；
                            # 无该键时保持开头重置的 None（文本协议轮）
                            if chunk.get("tool_calls"):
                                self._last_tool_calls = chunk["tool_calls"]
                            if chunk.get("usage"):
                                total_tokens = chunk["usage"].get("total_tokens", 0)
                                # Task 14：token 拆分落 trace（usage 缺失时保持 0）
                                prompt_tokens = chunk["usage"].get("prompt_tokens", 0) or 0
                                completion_tokens = chunk["usage"].get("completion_tokens", 0) or 0
                                self._last_round_usage = {
                                    "prompt_tokens": prompt_tokens,
                                    "completion_tokens": completion_tokens,
                                }
                            # 截断可见化：finish_reason=length 时告警 + 历史提示 + 置位标志
                            if chunk.get("finish_reason") == "length":
                                self._last_llm_truncated = True
                                await self._record_llm_truncation(max_tokens)
                            break

                        elif chunk["type"] == "error":
                            accumulated = chunk.get("accumulated", "")
                            error_msg = chunk.get("error", "Unknown error")
                            error_type = chunk.get("error_type", "unknown")
                            # 🔥 优先用 adapter 提供的 user_message；缺失时用安全占位，避免 raw error（可能含 API Key）泄露到日志/SSE
                            user_message = chunk.get("user_message") or f"[{error_type} 错误，无详细消息]"
                            logger.error(f"[{self.name}] Stream error ({error_type}): {error_msg}")

                            if chunk.get("usage"):
                                total_tokens = chunk["usage"].get("total_tokens", 0)
                                prompt_tokens = chunk["usage"].get("prompt_tokens", 0) or 0
                                completion_tokens = chunk["usage"].get("completion_tokens", 0) or 0
                                self._last_round_usage = {
                                    "prompt_tokens": prompt_tokens,
                                    "completion_tokens": completion_tokens,
                                }

                            # 使用特殊前缀标记 API 错误，让调用方能够识别
                            # 格式：[API_ERROR:error_type] user_message
                            if error_type in ("rate_limit", "quota_exceeded", "authentication", "connection"):
                                accumulated = f"[API_ERROR:{error_type}] {user_message}"
                                raise _LLMCriticalStreamError(error_type, user_message)
                            elif not accumulated:
                                accumulated = f"[系统错误: {error_msg}] 请重新思考并输出你的决策。"
                            break

                    except StopAsyncIteration:
                        break
                    except asyncio.TimeoutError:
                        # shield 已保证超时控制权必回此处（Py3.12 取消坑）。
                        # 显式取消在飞 fetch 并限时等其收口（吞取消的协程无法
                        # 强制杀死，到点即放弃等待），再 aclose 生成器强制释放
                        # （线程桥 stop_event 随之置位）；finally 会再 aclose 一次
                        # （幂等），这里先关是为了错误处理 await 期间不留悬挂流。
                        if fetch_task is not None and not fetch_task.done():
                            fetch_task.cancel()
                            try:
                                await asyncio.wait_for(
                                    asyncio.shield(fetch_task),
                                    timeout=_ST_FETCH_CANCEL_SETTLE_SECONDS,
                                )
                            except asyncio.CancelledError:
                                # 外层（watchdog/用户）取消必须传播；fetch 自我
                                # 取消经 shield 折出的 CancelledError（current task
                                # 无 cancel 请求）则继续超时收口
                                if asyncio.current_task().cancelling() > 0:
                                    raise
                            except Exception:
                                # fetch 收口的 StopAsyncIteration/TimeoutError 等：
                                # 吞掉，继续 aclose 与超时收口
                                pass
                        await _safe_aclose_stream(iterator)
                        timeout_type = "First Token" if not first_token_received else "Stream"
                        logger.error(f"[{self.name}] LLM {timeout_type} Timeout ({timeout}s)")
                        error_msg = f"LLM 响应超时 ({timeout_type}, {timeout}s)"
                        await self.emit_event("error", error_msg)
                        if not accumulated:
                             accumulated = f"[超时错误: {timeout}s 无响应] 请尝试简化请求或重试。"
                        break
                    
            finally:
                # F2 块 3：任何退出路径（正常 done/StopAsyncIteration/
                # 超时/外部取消）都释放 in-flight fetch 与迭代器——
                # aclose 触发线程桥 finally 置 stop_event，无悬挂流。
                self._stream_iter = None
                if fetch_task is not None and not fetch_task.done():
                    fetch_task.cancel()
                await _safe_aclose_stream(iterator)

            # P11：成功轮归零差异化采样档位（崩坏轮 _last_empty_kind=="degenerate"
            # 不归零，保持 boost 供下一轮注入；归零后自然恢复用户配置参数）。
            # P12 Wave3：F4 反向档（_f4_negative_streak）同步归零。
            if getattr(self, "_last_empty_kind", None) != "degenerate":
                self._degenerate_retry_boost = 0
                self._f4_negative_streak = 0
            return accumulated, total_tokens

        endpoint = self._llm_endpoint_key()
        try:
            # P9 稳定性簇：端点 degraded → 限流/熔断之前先降速（救援帧免收，
            # 由 rescue_frame contextvar 内部判定）
            try:
                await get_endpoint_health().maybe_throttle(endpoint)
            except Exception as _throttle_err:
                logger.debug(
                    f"[{self.name}] endpoint throttle failed (non-fatal): "
                    f"{_throttle_err}",
                    exc_info=True,
                )
            # 🔥 限流：令牌桶节流，防止压垮 LLM 服务（task-scoped，按 task_id 隔离）
            await self._get_llm_rate_limiter().acquire()
            # 🔥 熔断：LLM 服务降级时快速失败，避免级联故障
            accumulated, total_tokens = await get_llm_circuit().call(_consume)
        except CircuitOpenError:
            logger.warning(f"[{self.name}] LLM circuit open, rejecting call")
            # P9 记账修正：熔断 OPEN 帧无物理调用，不入端点窗口
            self._last_empty_kind = "no_physical_call"
            accumulated = f"[API_ERROR:circuit_open] LLM 服务熔断中，请稍后重试。"
            await self.emit_event("error", "LLM 服务熔断中，请稍后重试")
        except _LLMCriticalStreamError as e:
            # 关键 API 错误已由熔断器记录；accumulated 在 raise 前已经 nonlocal 设置
            logger.warning(f"[{self.name}] Critical LLM error recorded by circuit: type={e.error_type}, msg={e.user_message}")
            # P9 记账修正：critical stream error 帧不发生有效物理调用，不入窗口
            self._last_empty_kind = "no_physical_call"
        except asyncio.CancelledError:
            logger.info(f"[{self.name}] LLM call cancelled")
            raise
        except Exception as e:
            # 🔥 增强异常处理，避免吞掉错误
            logger.error(f"[{self.name}] Unexpected error in stream_llm_call: {e}", exc_info=True)
            await self.emit_event("error", f"LLM 调用错误: {str(e)}")
            accumulated = f"[LLM调用错误: {str(e)}] 请重试。"
        finally:
            # 正文流收尾（仅新协议且本轮发射过正文 token）：content_end 带正文全文，
            # 落库供 SSE 重连/历史回放校准，先于 thinking_end 发射；
            # tokens_used 写当轮 usage（degenerate 轮 0）
            if content_emitted:
                await self.emit_content_end(accumulated_content)
            # thinking_end：新协议传仅思考累计（思考区收尾显示思考文本而非正文）；
            # 旧后端无 kind 分流，保持传全文累计（前端 cleanThinkingContent 兼容路径不变）
            await self.emit_thinking_end(
                accumulated_reasoning if stream_has_kind else accumulated
            )
        
        # 🔥 记录空响应警告，帮助调试
        if not accumulated or not accumulated.strip():
            logger.warning(f"[{self.name}] Empty LLM response returned (total_tokens: {total_tokens})")
            # sandbox-verification-hard-gate Task 20：空响应形态分类，供上层
            # 空响应重试按形态选 nudge 文案（_empty_response_nudge）。
            # tool_calls 轮正文空属正常（调用参数在 tool_calls 中），不判空响应。
            # L2：degenerate（崩坏萌芽掐断）形态在检测点已置位，此处保留不覆盖。
            if self._last_empty_kind == "degenerate":
                pass
            elif self._last_tool_calls:
                self._last_empty_kind = None
            elif self._last_llm_truncated:
                # 形态 A：finish_reason=length 且正文空——reasoning 思考流吃光
                # 输出预算（截断事实提示已由 _record_llm_truncation 注入历史）
                self._last_empty_kind = "truncated"
            elif stream_has_kind and accumulated_reasoning.strip() and not accumulated_content.strip():
                # 形态 B：finish_reason=stop 且仅思考无正文——模型 reasoning 后
                # 自然停止零正文（无截断无服务端错误，纯模型行为退化）
                self._last_empty_kind = "reasoning_only"
            else:
                # 旧协议无 kind 分流 / API 错误恢复兜底文本等其他空响应
                self._last_empty_kind = "other"
        else:
            self._last_empty_kind = None

        # P9 端点软熔断：分类完成统一记账（no_physical_call 帧不入窗）
        self._record_endpoint_outcome(endpoint)

        # 空响应最后一搏（2026-09-29 层 3c）：第一遍空正文且无工具调用时，
        # 自动以「关思考 + 预算减半」重跑一次——生产实证空响应主因是思考流
        # 吃光预算（任务 c6d6cd09 / 327b6430 三轮 analysis 全空响应回退），
        # 关思考后同请求正文完整（对照实验实证）。成功即挽救本轮；失败继续
        # 上层空响应止损。跳过条件：已经是一搏（防递归）、degenerate 崩坏
        # 形态、tool_calls 轮（正文空属正常）、调用方已显式关闭思考
        # （思考已关仍空，与思考无关，一搏无助）。
        if (
            not _last_ditch
            and (not accumulated or not accumulated.strip())
            and not self._last_tool_calls
            and getattr(self, "_last_empty_kind", None) != "degenerate"
        ):
            caller_ctk = ((extra_params or {}).get("chat_template_kwargs") or {})
            caller_thinking = caller_ctk.get("enable_thinking")
            if caller_thinking is not False:
                ditch_params: Dict[str, Any] = dict(extra_params or {})
                merged_ctk: Dict[str, Any] = dict(caller_ctk)
                merged_ctk["enable_thinking"] = False
                ditch_params["chat_template_kwargs"] = merged_ctk
                # max_tokens 在 stream_llm_call 入口已按 Agent 类型回填（W1），
                # 此处恒非 None；max(512, …) 仅防御极小配置
                ditch_max = max(512, (max_tokens or 8192) // 2)
                ditch_happened = True
                # P9 稳定性簇：端点 degraded 时救援退避乘 backoff_factor
                try:
                    _breaker_factor = get_endpoint_health().backoff_factor(endpoint)
                except Exception:
                    _breaker_factor = 1.0
                # P5-1（2026-10-04）：救援序列——原样失败后依次：
                # ①一搏（关思考+预算减半）②退避15s+纯文本（去 tools）
                # ③退避30s+纯文本。过载窗口通常 <2 分钟，退避扛过即恢复
                # （生产实证 1fe2d9ce：过载空响应 2-4 秒/轮，30 秒即止损夭折）。
                rescue_plans = [
                    {"backoff": 0, "plain_text": False, "label": "关思考+预算减半"},
                    {"backoff": int(self._empty_response_backoff(1) * _breaker_factor),
                     "plain_text": True, "label": "退避15s+纯文本"},
                    {"backoff": int(self._empty_response_backoff(2) * _breaker_factor),
                     "plain_text": True, "label": "退避30s+纯文本"},
                ]
                for _plan in rescue_plans:
                    if _plan["backoff"]:
                        logger.warning(
                            f"[{self.name}] 空响应救援：退避 {_plan['backoff']}s 后"
                            f"以{_plan['label']}重试"
                        )
                        await asyncio.sleep(_plan["backoff"])
                    else:
                        logger.warning(
                            f"[{self.name}] 空响应救援：{_plan['label']}重试一次"
                        )
                    await self.emit_event(
                        "warning",
                        f"检测到空响应，自动以{_plan['label']}重试（救援 {rescue_plans.index(_plan) + 1}/3）",
                    )
                    _plan_params: Dict[str, Any] = dict(ditch_params)
                    _plan_tools = None if _plan["plain_text"] else tools
                    try:
                        # P9 单收费点：救援嵌套调用经 rescue_frame 标记，帧内
                        # maybe_throttle 免收（防降速与救援退避自激励叠加）
                        from app.core.llm_endpoint_health import rescue_frame

                        with rescue_frame():
                            ditch_acc, ditch_tokens = await self.stream_llm_call(
                                messages,
                                temperature=temperature,
                                max_tokens=ditch_max,
                                auto_compress=auto_compress,
                                tools=_plan_tools,
                                response_format=response_format,
                                extra_params=_plan_params,
                                _last_ditch=True,
                            )
                        # I1（审查 2026-09-29）：累加而非覆盖——全部救援尝试的
                        # tokens 都计入调用方 token 预算记账
                        total_tokens += ditch_tokens
                        accumulated = ditch_acc
                        if accumulated and accumulated.strip():
                            self._last_empty_kind = None
                            break
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # 救援失败不致命，继续下一档或按空响应收尾
                        logger.warning(
                            f"[{self.name}] 空响应救援失败（{_plan['label']}，{exc!r}）"
                        )

        # sandbox-verification-hard-gate Task 14：每轮 LLM 调用落 trace
        # （每轮一次而非每 chunk；取消路径 re-raise 不经过此处，不记账）。
        # I2（审查 2026-09-29）：一搏轮由内层调用自记一条 trace（真实发生的
        # 一搏调用），外层第一遍空轮无产出、且其 tokens/truncated 字段已被
        # 内层重置串台——外层跳过，避免 llm_calls 双记与归因错位。
        if not ditch_happened:
            self._trace_llm_call(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                duration_ms=int((time.monotonic() - llm_start) * 1000),
                truncated=self._last_llm_truncated,
            )

        return accumulated, total_tokens

    async def _record_llm_truncation(self, max_tokens_arg: Optional[int]) -> None:
        """finish_reason=length 的可见化处理（fix-audit-observability-time-governance Task 2）。

        发射 warning 事件（含 agent 名/迭代号/max_tokens 值）并向对话历史追加截断提示，
        供下一轮 LLM 压缩或分批输出。全部失败均非致命（仅记录日志），不影响主流程。
        """
        try:
            effective_max = max_tokens_arg
            if effective_max is None:
                effective_max = getattr(
                    getattr(self.llm_service, "config", None), "max_tokens", None
                )
            max_tokens_desc = str(effective_max) if effective_max else "用户配置 max_tokens"

            warning_msg = (
                f"[{self.name}] 第 {self._iteration} 轮 LLM 输出被 max_tokens 截断"
                f"（finish_reason=length，max_tokens={max_tokens_desc}），"
                f"请压缩输出或分批输出"
            )
            logger.warning(warning_msg)
            await self.emit_event("warning", warning_msg)

            # 追加到真实对话历史（而非本次 messages 引用——auto_compress 时
            # messages 可能已被替换为压缩后的新列表）
            history = getattr(self, "_conversation_history", None)
            if isinstance(history, list):
                history.append({
                    "role": "user",
                    "content": "（系统提示：上一轮输出被 max_tokens 截断，请压缩输出或分批输出）",
                })
        except Exception as e:
            # 截断可见化本身失败不得影响 LLM 调用主流程
            logger.error(f"[{self.name}] 截断提示处理失败（非致命）: {e}", exc_info=True)

    def _empty_response_nudge(self, *, tool_hint: str = "") -> str:
        """按最近一轮空响应形态返回针对性重试 nudge（sandbox-verification-hard-gate Task 20）。

        信号由 stream_llm_call 在空响应时写入 self._last_empty_kind：
        - "reasoning_only"：finish_reason=stop 且仅思考无正文（模型思考后自然停止，
          纯模型行为退化）——明确告知"不要重复思考，直接输出 Action"；
        - "truncated"：finish_reason=length 正文空（思考流耗尽输出预算）——截断事实
          已由 _record_llm_truncation 的历史提示告知，此处只补归因与行动要求，
          不重复"截断"字样；
        - "other"/None：返回空串，调用方维持现有泛化重试提示。

        Args:
            tool_hint: tools 协议下的工具调用提示片段（如"或调用 submit_findings
                提交报告"），拼入 Action 指引括号；文本协议传空串。
        """
        kind = getattr(self, "_last_empty_kind", None)
        if kind == "reasoning_only":
            action_guide = "直接输出下一步的 Action: 与 Action Input:"
            if tool_hint:
                action_guide += f"（{tool_hint}）"
            return (
                "[系统提示：你上一轮只输出了思考过程就结束了，没有给出任何行动或结论。"
                f"请不要再重复思考，{action_guide}。]"
            )
        if kind == "truncated":
            return (
                "[系统提示：思考过程耗尽输出预算导致行动丢失。"
                "请大幅精简思考，尽快给出 Action。]"
            )
        if kind == "degenerate":
            action_guide = "直接输出一个 Thought+一个 Action: 与 Action Input:"
            if tool_hint:
                action_guide += f"（{tool_hint}）"
            return (
                "[系统提示：上一轮输出被重复检测丢弃（F2）。"
                "下一轮禁止同轮并行多个 Action/工具调用，"
                f"每次只输出一个动作块，且不要重复相同内容，{action_guide}。]"
            )
        return ""

    # ============ P9（2026-10-08）：无标签 JSON 提取 + 格式 nudge ============

    def _record_gate_observation(
        self, gate: str, reason: str, extra: Optional[Dict[str, Any]] = None
    ) -> None:
        """子 Agent 版 gate 观察记录（与 OrchestratorAgent 同名方法同构）。

        收口时供上层读取；extra 可携带结构化明细。
        """
        from datetime import datetime, timezone

        entry: Dict[str, Any] = {
            "gate": gate,
            "reason": reason,
            "time": datetime.now(timezone.utc).isoformat(),
        }
        if extra:
            entry.update(extra)
        getattr(self, "_gate_observations", []).append(entry)

    def _extract_unlabeled_input(
        self, action: str, text: str
    ) -> Optional[Dict[str, Any]]:
        """P9-1a：无 "Action Input:" 标签时，提取 Action 行后的 JSON 参数。

        生产实证（P9 根因簇 A）：约半数 LLM 文本输出省略 Action Input 标签，
        参数完整地直接跟在 Action 行后；旧解析器在该情形静默给 ``{}``，
        经 R1 失效校验放行后直达工具裸 TypeError，模型收不到参数却发过参数，
        无法自愈。

        提取规则（审查修正定稿）：

        1. ``re.finditer(r"Action:\\s*<action>\\b[^\\n]*(?:\\n|$)")`` 遍历全部
           匹配——Thought 中引用 "Action: x" 不致假阴性（逐点尝试，首个成功
           者胜）；
        2. 取匹配点之后的 remainder，以行首边界正则截断到下一段标记
           （Thought/Final Answer/Observation/Action，允许 ``**`` 加粗）；
        3. 剥离 ```json 围栏后 strip，首字符须为 ``{`` 或 ``[``；
        4. ``AgentJsonParser.parse_any(block, default=None)``，仅接受 dict；
        5. DEGRADED_EMPTY：解析为空 dict 且 block 非精确 ``"{}"`` → 视为失败
           （坏碎片/普通文本不得被 json-repair "修复" 成空参）。
        """
        if not action or not text:
            return None
        action_line = re.compile(
            r"Action:\s*" + re.escape(action) + r"\b[^\n]*(?:\n|$)"
        )
        for m in action_line.finditer(text):
            remainder = text[m.end():]
            boundary = re.search(
                r"\n\s*(?:\*\*)?(?:Thought|Final Answer|Observation|Action)"
                r"\s*(?:\*\*)?\s*:",
                remainder,
            )
            block = remainder[:boundary.start()] if boundary else remainder
            # 剥离 ```json / ``` 围栏（开/闭围栏分别处理，容忍尾随后续）
            block = re.sub(r"^\s*```(?:json)?\s*", "", block)
            block = re.sub(r"\s*```\s*$", "", block)
            block = block.strip()
            if not block or block[0] not in "{[":
                continue
            parsed = AgentJsonParser.parse_any(block, default=None)
            if not isinstance(parsed, dict):
                continue
            # DEGRADED_EMPTY：非显式 "{}" 的空 dict 判失败
            if not parsed and block != "{}":
                continue
            return parsed
        return None

    # 连续格式错误阈值：达到后停止格式重试，按收口路径处理（防子 Agent
    # 空转耗尽全部迭代）。
    SUBAGENT_FORMAT_STALL_LIMIT = 8

    def _subagent_format_nudge(self) -> str:
        """P9-1b：构造自包含的输出格式纠正提示（含两种合法形态示例）。"""
        n = getattr(self, "_sub_format_retry", 0) + 1
        self._sub_format_retry = n
        return (
            "[系统提示：你的上一轮输出格式不符合要求，工具未能解析出 Action 参数。"
            f"这是第 {n} 次输出格式纠正。请严格按以下两种合法形态之一输出，"
            "且参数必须是完整 JSON 对象。\n\n"
            "形态一（带 Action Input 标签）：\n"
            "Action: read_file\n"
            'Action Input: {"file_path": "app/main.py"}\n\n'
            "形态二（JSON 直接跟在 Action 行后，可省略 Action Input 标签）：\n"
            "Action: read_file\n"
            '{"file_path": "app/main.py"}\n\n'
            "注意：file_path 等必填参数必须给出实际值，"
            "禁止只写 Action 行却不提供 JSON 参数。]"
        )

    def _trace_format_nudge(self, n: int) -> None:
        """audit_trace 增加 nudge marker 条目（success 语义中立：不计成功/失败）。"""
        tm = getattr(self, "trace_manager", None)
        if tm is None:
            return
        try:
            add_marker = getattr(tm, "add_marker", None)
            if add_marker is None:
                return
            add_marker(
                f"格式 nudge 第 {n} 次",
                {
                    "kind": "subagent_format_nudge",
                    "attempt": n,
                    "detail": (
                        f"输出格式无法解析，第 {n} 次注入纠正提示"
                        "（语义中立，不计成功也不计失败）"
                    ),
                },
                marker_type="format_nudge",
            )
        except Exception:
            logger.debug(f"[{self.name}] trace format nudge failed", exc_info=True)

    async def _handle_subagent_format_failure(self) -> str:
        """P9-1b：主循环解析失败时的统一处理。

        Returns:
            - ``"nudge"``：已发前端 warning + trace marker + 追加 user nudge，
              调用方应 continue（本轮不写 assistant 历史/不 append _steps）；
            - ``"stalled"``：连续格式错误达 SUBAGENT_FORMAT_STALL_LIMIT，
              已记 gate observation，调用方应跳到收口。
        """
        nudge = self._subagent_format_nudge()
        n = self._sub_format_retry
        await self.emit_event(
            "warning",
            f"模型输出格式无法解析（第 {n} 次），已注入输出格式纠正提示要求重试",
        )
        self._trace_format_nudge(n)
        self._conversation_history.append({"role": "user", "content": nudge})
        if n >= self.SUBAGENT_FORMAT_STALL_LIMIT:
            self._record_gate_observation(
                "subagent_format_stalled",
                f"连续 {n} 次输出格式错误无法解析，停止格式重试并收口",
            )
            logger.warning(
                f"[{self.name}] subagent format stalled after {n} consecutive failures"
            )
            return "stalled"
        return "nudge"

    # ============ P9 稳定性簇：端点软熔断接入辅助 ============

    def _llm_endpoint_key(self) -> str:
        """当前 LLM 调用的端点键（llm_service.config.base_url）。

        base_url 缺失时用稳定兜底键——单端点部署下所有帧同桶，
        不因为 None 散落到每帧独立桶。
        """
        cfg = getattr(self.llm_service, "config", None)
        base = getattr(cfg, "base_url", None) if cfg is not None else None
        return base or "__default_endpoint__"

    def _round_tokens_for_event(self) -> int:
        """事件级 tokens_used：当轮 usage（prompt+completion）；degenerate 轮 0。"""
        if getattr(self, "_last_empty_kind", None) == "degenerate":
            return 0
        usage = getattr(self, "_last_round_usage", None)
        if not usage:
            return 0
        try:
            return int(usage.get("prompt_tokens", 0) or 0) + int(
                usage.get("completion_tokens", 0) or 0
            )
        except AttributeError:
            return 0

    def _record_endpoint_outcome(self, endpoint: str) -> None:
        """分类完成后统一记账：empty=bool(_last_empty_kind)。

        记账修正：``no_physical_call`` 帧（熔断 OPEN / critical stream
        error，无物理调用）跳过，不入窗口；其余帧（含 degenerate）
        如实记录。
        """
        kind = self._last_empty_kind
        if kind == "no_physical_call":
            return
        try:
            get_endpoint_health().record(endpoint, empty=bool(kind))
        except Exception:
            logger.debug(
                f"[{self.name}] endpoint record failed", exc_info=True
            )

    def _note_orderly_stop(self) -> None:
        """degenerate 掐断点：orchestrator 轮置有序收口标志。

        子 Agent 轮不置位（该标志仅控制 orchestrator 收口段补发）。
        """
        try:
            if self.config.agent_type == AgentType.ORCHESTRATOR:
                self._orderly_stopped = True
        except Exception:
            logger.debug(
                f"[{self.name}] note orderly stop failed", exc_info=True
            )

    # R-C1（2026-09-26）：truncated 空响应连续止损。生产实证（任务 c0c6182f）
    # Qwen3.8-27B 思考流吃光 max_tokens 属系统性工况——重试大概率同样截断，
    # 既有累计 5 次上限会空转 5 轮（每轮约 100 秒 / 4k-10k tokens）才兜底。
    # 连续 3 轮 truncated 即止损，非空轮重置计数（模型恢复即重新计数）。
    TRUNCATED_EMPTY_STOP_LIMIT = 5
    # vfix3: F2 结构性误报丢弃重试上限（与上游空响应计数分离）
    DEGENERATE_RETRY_LIMIT = 8

    # L2（2026-09-26）：生成崩坏萌芽检测阈值。模型采样崩坏（字符墙/循环）
    # 概率性发生（梯度实验实证蓝鉴侧输入无法消除），萌芽即掐断本轮静默重试，
    # 崩坏文本不对用户展示。阈值保守：正常审计文本（含 '----' 分隔线）同字符
    # run 极少超过 30；25 字符重复子串在正常文本中几乎不出现。
    DEGENERACY_CHAR_RUN_LIMIT = 30
    DEGENERACY_LOOP_MIN = 25
    # P10 步骤 2c：F2 节流间隔（文本每增长该字符数才扫一次 tail500）。
    # 旧值 1024 是从未接线的死常量（实际代码裸写 64）——清理后复用本名、
    # 收紧为 24（前提：步骤 1 良性语料全绿；每次最多早抓 40 字符）。
    DEGENERACY_LOOP_CHECK_INTERVAL = 24
    # P10 步骤 2b 防护 + 2026-12-29 F2 误判修复：F2 确认窗**总长** 48 字
    # （已匹配 loop_min=25 + 需继续一致的扩展 23 字），所有配对（同行/跨行）
    # 统一适用；流尾不足 48 时推迟到文本继续增长再判。真循环扩展持续一致；
    # 路径/端点枚举共享前缀很快分歧（tomcat 现网 5 样本实测最大 40 字处分歧，
    # 均 <48 → 豁免）。旧实现只在同行比较且 avail 可只剩 25 字自比 → 误判。
    DEGENERACY_LOOP_CONFIRM_LEN = 48
    # vfix5 perf：F2 豁免判定的局部扫描窗（尾窗 500 + 回溯 Action 头/逻辑行）。
    # 所有 line/fence/action/count 查询限定在该窗口内，避免长文本每次配对 O(n)。
    DEGENERACY_SCAN_REGION_CHARS = 2048

    # F3 字符异常墙（2026-09-29 层 3b）：截断轮输出被垃圾字符（如 "ÿd½ôÿéúÇ"、
    # "max ~ff files"）污染时源头丢弃。正常文本误伤面评估：扩展 Latin-1 连片
    # 无空格 run ≥6 在代码/审计文本中几乎不出现（法语单词重音字符最多连 3-4）；
    # 替换符/未映射符在业务文本中不应出现。
    GARBLED_EXT_LATIN_RUN_LIMIT = 6
    _GARBLED_RARE_CHARS = frozenset("\ufffd\ufffe\uffff")

    # F4 标点密度漂移（2026-10-02 部署对照实证，任务 bba4d002）：关思考后
    # 长正文"无标点面条"——repetition_penalty 持续惩罚高频标点 + fp8 魔改
    # 权重长输出漂移，F1/F2/F3 均抓不到。判据：尾 500 字符窗口内句读
    # （。！？；：，、.!?;: 换行）≤2 且总长 ≥800。正常中文 500 字符句读
    # 约 8-15 个；代码块有分号/换行不误伤。
    PUNCT_DRIFT_MIN_LENGTH = 800
    PUNCT_DRIFT_WINDOW = 500
    PUNCT_DRIFT_MIN_MARKS = 3
    # vfix5：补 ASCII 逗号（原遗漏——JSON/代码参数列表逗号不计句读，
    # F4 误伤高逗号密度的结构化输出）；字面转义换行 \\n 在 _has_punctuation_drift
    # 中单独计数（JSON 字符串内的换行不是实际换行符）。
    _PUNCT_MARKS = frozenset("。！？；：，、,.!?;:\n\r")
    # P10 步骤 1：F4 数据字面量豁免——尾窗口内成对引号区间字符占比 ≥60%
    # （窗口主体是 hex/base64 等数据而非正文）时不判标点漂移。
    PUNCT_DRIFT_DATA_FRACTION = 0.6

    # P10 步骤 1：F1/F2/F3 行级与字面量豁免形态。
    # F1 分隔线/标题整行白名单字符（markdown HR：-/*/_；setext 标题：=/−）。
    _SEPARATOR_LINE_CHARS = frozenset("-=_*")
    # P10 终审 Fix-2：豁免长度上界——现实 markdown HR / setext 标题 ≤100；
    # 代码缩进 run ≤120。超长同符整行恢复判 F1（防豁免被超长崩坏利用）。
    BENIGN_SEPARATOR_RUN_MAX = 100
    BENIGN_INDENT_RUN_MAX = 120
    # F2 跨行整行重复的结构性样板白名单（import/include/using 声明）。
    _BOILERPLATE_LINE_RE = re.compile(
        r"^\s*(?:import\s|#\s*include\b|from\s+[\w.]+\s+import\s"
        r"|using\s+[\w:]+;)"
    )
    # P10 终审 Fix-3：样板配对豁免重复上界——同一整行在尾窗口（tail500）
    # 出现 ≥8 行时不再视为结构样板，仍判 F2。
    BOILERPLATE_REPEAT_MAX = 8

    # P10 步骤 0：崩坏样本独立诊断通道。文件名固定于任务 trace 目录
    # （<AUDIT_TRACE_DIR>/<task_id[:8]>/，目录解析与 audit_trace.py 同构），
    # 追加模式；尾部样本取 accumulated 最后 DEGENERATE_SAMPLE_TAIL 字符。
    DEGENERATE_SAMPLES_FILENAME = "degenerate_samples.jsonl"
    DEGENERATE_SAMPLE_TAIL = 800

    @staticmethod
    def _estimate_token_count(text: str) -> int:
        """本地 token 估算（tiktoken cl100k_base）。

        ⚠️ 本地估算口径，非端点计费值——仅用于崩坏轮等端点 usage 不可得
        场景的浪费核账；空文本为 0；tiktoken 不可用/异常时按
        ``max(1, len(text)//4)`` 粗估（口径同 rag/splitter.py 的兜底）。
        """
        if not text:
            return 0
        try:
            import tiktoken

            enc = tiktoken.get_encoding("cl100k_base")
            return len(enc.encode(text))
        except Exception:
            return max(1, len(text) // 4)

    def _estimate_prompt_tokens(
        self, messages: list[dict[str, Any]] | None
    ) -> int:
        """请求侧 prompt token 本地估算（轮启动挂点，cl100k_base）。

        取 auto_compress 之后实际发出的消息列表，拼接各条 content 估算；
        content 为非字符串（多模态/结构化）时按 JSON 序列化计入。
        ⚠️ 本地估算口径，非端点计费值。
        """
        parts: list[str] = []
        for msg in messages or []:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                parts.append(content)
            elif content is not None:
                parts.append(json.dumps(content, ensure_ascii=False))
        return self._estimate_token_count("\n".join(parts))

    async def _persist_degenerate_sample(
        self, degeneracy: Optional[str], accumulated: str
    ) -> None:
        """P10 步骤 0：崩坏样本留存（独立诊断通道）。

        ⚠️ 防护铁律：崩坏文本严禁进 SSE / 前端 / 报告 / audit_trace 业务
        统计——崩坏文本不对用户固化展示。本通道完全独立：不调用
        event_manager/emit（无任何事件外发），不写 AuditTraceManager 的
        trace_md/trace_json 业务写点，仅追加本地诊断文件
        ``<AUDIT_TRACE_DIR>/<task_id[:8]>/degenerate_samples.jsonl``；目录
        解析复用 audit_trace.py 的 ``base_dir / task_id[:8]`` 约定。

        任何失败（无 task_id、建目录/写文件异常）仅 logger.debug，绝不
        阻断掐断主流程。任务目录权限收紧为 0700、样本文件权限 0600。

        保留期限：样本仅作崩坏核账诊断，建议保留 30 天，由运维定期
        清理；或在任务删除时随任务 trace 目录（本目录与 audit_trace
        共用 ``<AUDIT_TRACE_DIR>/<task_id[:8]>/``）一并清理。
        """
        try:
            task_id = getattr(self, "task_id", None)
            if not task_id or not degeneracy:
                return
            import os
            from pathlib import Path

            from app.core.config import settings

            # 目录解析与 AuditTraceManager 一致（audit_trace.py:54-56）
            task_dir = Path(settings.AUDIT_TRACE_DIR) / task_id[:8]
            task_dir.mkdir(parents=True, exist_ok=True)
            # P10 终审 Fix-4：任务目录权限 0700（既有目录同样收紧；
            # chmod 失败不阻断，仅吞 OSError）
            try:
                os.chmod(task_dir, 0o700)
            except OSError:
                pass
            sample_path = task_dir / self.DEGENERATE_SAMPLES_FILENAME
            text = accumulated or ""
            record = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "task_id": task_id,
                "agent": self.name,
                "iteration": getattr(self, "_iteration", None),
                "degeneracy": degeneracy,
                "len": len(text),
                "tail": text[-self.DEGENERATE_SAMPLE_TAIL:],
                # 保留原 usage 键：端点真值（done/error 携带）若可得仍写
                "usage": getattr(self, "_last_round_usage", None),
                # P10 终审 Fix-1：usage 不可得（崩坏在 done 前掐断）时的
                # 浪费核账凭证。均为本地估算口径，非端点计费值——
                # est_completion_tokens 对 accumulated 现算；
                # est_prompt_tokens 为轮启动处记录的请求侧估算。
                "est_completion_tokens": self._estimate_token_count(text),
                "est_prompt_tokens": getattr(
                    self, "_last_round_est_prompt_tokens", None
                ),
            }
            with open(sample_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False))
                f.write("\n")
            try:
                os.chmod(sample_path, 0o600)
            except OSError:
                pass
        except Exception:
            logger.debug(
                f"[{getattr(self, 'name', 'agent')}] persist degenerate "
                "sample failed",
                exc_info=True,
            )

    @staticmethod
    def _has_punctuation_drift(text: str) -> Optional[str]:
        """F4 标点密度漂移检测（纯函数）。命中返回形态 "F4"，否则 None。"""
        if not text or len(text) < BaseAgent.PUNCT_DRIFT_MIN_LENGTH:
            return None
        window_start = len(text) - BaseAgent.PUNCT_DRIFT_WINDOW
        window = text[window_start:]
        # P10 步骤 1：数据字面量豁免——逐行统计窗口内落在成对引号区间
        # （hex/base64 等数据）的字符数；窗口主体是数据而非正文时不判漂移。
        data_chars = 0
        # 引号区间不跨行：只需检查与窗口相交的物理行（从窗口起点所在行开始）
        pos = text.rfind("\n", 0, window_start) + 1
        while pos < len(text):
            next_nl = text.find("\n", pos)
            if next_nl == -1:
                next_nl = len(text)
            line = text[pos:next_nl]
            if next_nl > window_start:
                base_in_line = window_start - pos
                for span_start, span_end in BaseAgent._quoted_literal_spans(line):
                    lo = max(span_start, base_in_line)
                    hi = min(span_end, len(line))
                    if hi > lo:
                        data_chars += hi - lo
            pos = next_nl + 1
        if (
            data_chars
            >= BaseAgent.PUNCT_DRIFT_DATA_FRACTION * len(window)
        ):
            return None
        marks = sum(1 for ch in window if ch in BaseAgent._PUNCT_MARKS)
        # vfix5：JSON/Action 参数中的字面转义换行（\\n / \\r）等价于实际换行，
        # 计入句读密度——否则代码/JSON 负载窗（无真实换行、逗号又少）会被 F4 误杀。
        marks += window.count("\\n") + window.count("\\r")
        if marks < BaseAgent.PUNCT_DRIFT_MIN_MARKS:
            return "F4"
        return None

    @staticmethod
    def _quoted_literal_spans(line: str) -> List[Tuple[int, int]]:
        """同行成对引号的字面量内部区间（左闭右开，不含引号本身）。

        按引号类型分别配对（连续两个为一对）；不成对的引号不产生区间。
        可解释规则：合法代码/数据中引号在同一物理行内成对出现；崩坏文本
        的引号不成对、或 run 冲出引号，均不构成豁免。
        """
        spans: List[Tuple[int, int]] = []
        for quote in ('"', "'", "`"):
            positions = [i for i, ch in enumerate(line) if ch == quote]
            for k in range(0, len(positions) - 1, 2):
                spans.append((positions[k] + 1, positions[k + 1]))
        return spans

    @staticmethod
    def _inside_quoted_literal(text: str, start: int, end: int) -> bool:
        """[start, end) 是否完全位于某行的成对引号字面量区间内。"""
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        if line_end == -1:
            line_end = len(text)
        local_start = start - line_start
        local_end = end - line_start
        for span_start, span_end in BaseAgent._quoted_literal_spans(
            text[line_start:line_end]
        ):
            if span_start <= local_start and local_end <= span_end:
                return True
        return False

    @staticmethod
    def _has_garbled_wall(text: str) -> Optional[str]:
        """F3 字符异常墙检测（尾 200 窗口，纯函数，无状态）。

        命中返回形态 "F3"，否则 None（P10 步骤 0 起；真值语义不变，
        既有 bool 上下文调用方判真值兼容）。P10 步骤 1 起：扩展 Latin-1
        连片仅在被同行成对引号包裹（源码字节数据）时豁免；U+FFFD/U+FFFE/
        U+FFFF 损坏符任何位置都命中（解码失败标记，无合法角色）。
        """
        if not text:
            return None
        tail = text[-200:]
        offset = len(text) - len(tail)
        if any(ch in BaseAgent._GARBLED_RARE_CHARS for ch in tail):
            return "F3"
        run = 0
        for idx, ch in enumerate(tail):
            if 0x80 <= ord(ch) <= 0xFF:
                run += 1
                if run >= BaseAgent.GARBLED_EXT_LATIN_RUN_LIMIT:
                    end = offset + idx + 1
                    start = end - run
                    if not BaseAgent._inside_quoted_literal(
                        text, start, end
                    ):
                        return "F3"
            else:
                run = 0
        return None

    def _is_garbled_truncated_output(self, step: Any, llm_output: str) -> bool:
        """截断轮乱码守门（2026-09-29 层 3a）：仅当本轮 length 截断 且 解析出
        step 且 输出含字符异常墙时判 True——调用方据此丢弃本轮决策（不执行、
        不传子 Agent），追加压缩输出提示后重试。非截断轮乱码留给 degeneracy
        检测管线，截断正常轮不误伤。"""
        return bool(
            step is not None
            and getattr(self, "_last_llm_truncated", False)
            # _has_garbled_wall P10 起返回形态 "F3"/None：本守门契约为
            # bool，bool() 归一，调用方真值语义不变。
            and bool(self._has_garbled_wall(llm_output or ""))
        )

    # P12 Wave1.3（降级语义）：交卷协议标记检测——spike 实测 salvage 良率
    # 不达标（三字段齐备 0%），按裁决④降级为「只纠正不抢救」：含交卷标记的
    # 崩坏轮整轮丢弃（铁律不变），仅计数留痕供观测区分普通崩坏轮。
    _SUBMIT_MARKER_RE = re.compile(
        r"Action:\s*submit_findings|Final Answer:\s*\{|\"findings\"\s*:"
    )

    def _has_submit_marker(self, text: str) -> bool:
        return bool(self._SUBMIT_MARKER_RE.search(text or ""))

    def _detect_output_degeneracy(self, text: str) -> Optional[str]:
        """检测生成文本的崩坏萌芽特征，命中即丢弃本轮静默重试。

        P10 步骤 0 起返回形态枚举（未命中返回 None；调用点判真值，与旧
        bool 形态兼容）：
        - "F1" 字符墙：同字符连续 run >= DEGENERACY_CHAR_RUN_LIMIT（尾 200
          窗口，每 chunk 后调用，毫秒级）；
        - "F2" 循环：尾 500 窗口存在 >= DEGENERACY_LOOP_MIN 字符重复子串
          （节流：文本每增长 DEGENERACY_LOOP_CHECK_INTERVAL 才查一次）；
        - "F3" 字符异常墙：混入垃圾字符（截断/采样崩坏残留）；
        - "F4" 标点密度漂移：长正文无句读（关思考后输出通道的温和退化形态）。
        正常文本（含 '----' 分隔线、常规重复强调）不触发。
        """
        if not text or len(text) < self.DEGENERACY_CHAR_RUN_LIMIT:
            return None
        tail = text[-200:]
        tail_offset = len(text) - len(tail)
        cur = 1
        prev = ""
        for idx, ch in enumerate(tail):
            if ch == prev:
                cur += 1
                if cur >= self.DEGENERACY_CHAR_RUN_LIMIT:
                    end = tail_offset + idx + 1
                    start = end - cur
                    if not self._is_benign_char_run(text, start, end):
                        return "F1"
            else:
                cur = 1
                prev = ch
        prev_len = getattr(self, "_deg_last_loop_check", 0)
        if len(text) >= 120 and len(text) - prev_len >= (
            self.DEGENERACY_LOOP_CHECK_INTERVAL
        ):
            self._deg_last_loop_check = len(text)
            loop_min = self.DEGENERACY_LOOP_MIN
            # P10 步骤 2b：反向搜索「终点新进入窗口」的第二落点。旧实现
            # 仅正向枚举片段起点且硬编码上限——长干净基底后正文循环的片段
            # 起点在 tail500 深位时漏扫，首命中实测迟至正文 330 字符。
            # 若配对在上次检查时已完整落在 tail500 内，当时即应被发现；
            # 故新配对的第二落点终点必在新增长区间（prev_len, len(text)]
            # 内——只枚举这些候选 k，向窗口前半部反向 find 首次出现。
            # 与全窗口正向扫描结果逐构造等价（9 类语料实证），成本由
            # O(W²)/轮降为 O(n)/轮。
            win_start = max(0, len(text) - 500)
            # vfix5b 阻塞2：一次 _detect 调用只构建一次局部扫描上下文（Action 头/
            # 协议边界索引、局部文本窗），所有配对豁免查询复用，避免 O(n) 全文扫描。
            # 延迟到首个候选配对再构建：无重复候选的增量轮零额外成本。
            scan_ctx: Optional[Dict[str, Any]] = None
            # F2 误判修复（2026-12-29）：待确认配对（avail<CONFIRM_LEN 被
            # continue 推迟）条件为 len(text)-k<48 即 k>prev_len-48；k_lo 向前
            # 保留 CONFIRM_LEN，确保该配对在下一轮（文本增长后）仍被重检并
            # 凑满确认窗（同时覆盖新增长带 [prev_len-loop_min, ...]）。
            k_lo = max(win_start, prev_len - self.DEGENERACY_LOOP_CONFIRM_LEN)
            k_hi = len(text) - loop_min
            for k in range(k_lo, k_hi + 1):
                frag = text[k:k + loop_min]
                i = text.find(frag, win_start, k)
                if i == -1:
                    continue
                if scan_ctx is None:
                    scan_ctx = self._build_scan_context(text)
                if self._is_benign_repetition(text, i, k, scan_ctx):
                    continue
                # F2 误判修复（2026-12-29）：所有配对统一要求「连续一致总长
                # 达 CONFIRM_LEN=48 字」才判真循环（前 loop_min=25 已匹配，
                # 仍需扩展 23 字一致）。原实现只对同物理行做确认、且 avail 只剩
                # 25 字时拿刚匹配片段自比（必然相等）→ 路径/端点枚举共享前缀
                # 跨行重复均被误判 F2。流尾 avail 不足 48 → continue 推迟到
                # 文本继续增长（k_lo 保留 48 字待确认带）；共享前缀很快分歧
                # （现网 5 样本实测 ≤40 字处分歧）→ 豁免；真周期循环扩展持续
                # 一致（33 字循环 3 连、4 连 30 字段等）→ 仍判 F2。
                required = self.DEGENERACY_LOOP_CONFIRM_LEN
                avail = min(len(text) - i, len(text) - k, required)
                if avail < required:
                    continue
                if text[i + loop_min:i + required] != text[k + loop_min:k + required]:
                    continue
                # vfix3: F2 结构化误报豁免（见 _is_benign_structured_repetition）
                if self._is_benign_structured_repetition(text, i, k, ctx=scan_ctx):
                    continue
                return "F2"
        # F3 字符异常墙：混入垃圾字符（截断/采样崩坏残留）同样判崩坏丢弃
        f3 = self._has_garbled_wall(text)
        if f3:
            return f3
        # F4 标点密度漂移：长正文无句读（关思考后输出通道的温和退化形态）
        f4 = self._has_punctuation_drift(text)
        if f4:
            return f4
        return None

    def _is_benign_char_run(
        self, text: str, start: int, end: int
    ) -> bool:
        """P10 步骤 1：F1 良性形态判定（精确形态，非阈值放松）。

        ①整行（允许行尾 CR）仅由分隔符 -/=/ * /_ 构成且 3–100 字符——
        markdown 水平分隔线 / setext 标题下划线（P10 终审 Fix-2 加 ≤100
        上界）；②行首纯空白 run 且 ≤120——代码缩进（Fix-2 加 ≤120 上界）；
        ③run 完全位于同行成对引号的字面量区间内——字符串数据。
        """
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        if line_end == -1:
            line_end = len(text)
        line = text[line_start:line_end]
        ch = text[start]
        # ① 行级分隔线 / 标题（长度上界 100，超长恢复判 F1）
        if ch in self._SEPARATOR_LINE_CHARS:
            stripped = line.rstrip("\r")
            if (
                3 <= len(stripped) <= self.BENIGN_SEPARATOR_RUN_MAX
                and stripped == ch * len(stripped)
            ):
                return True
        # ② 行首缩进空白（run 上界 120，超长恢复判 F1）
        if (
            start == line_start
            and ch in " \t"
            and (end - start) <= self.BENIGN_INDENT_RUN_MAX
        ):
            return True
        # ③ 字面量内数据
        local_start = start - line_start
        local_end = end - line_start
        for span_start, span_end in self._quoted_literal_spans(line):
            if span_start <= local_start and local_end <= span_end:
                return True
        return False

    # vfix5：Action 头不再限行首——生产实盘模型常写 `...300.Action: read_file`
    # （Thought 与 Action 同行、句读直连），旧 `^` 锚点漏检首块 → action 块
    # 混淆为同块，结构化豁免失效（8b0a 19 条中 6 条 / 77d3 中多条多 Action 样本）。
    # 允许行首或句读标点（。.!?；;）直连/空白后的 Action 头。
    _ACTION_LINE_RE = re.compile(
        r"(?m)(?:^|[。.!?；;])\s*(Action:\s*[^\n]+)"
    )
    _ACTION_NEXT_LINE_RE = re.compile(
        r"(?m)(?:^|[。.!?；;])\s*(?:Action:|Thought:|Final Answer:|Observation:)"
    )
    _STRUCTURED_JSON_FIELD_RE = re.compile(r'"[^"\n]{1,40}"\s*:\s*')
    _STRUCTURED_FILE_EXT_RE = re.compile(
        r"\.(?:java|py|js|ts|jsx|tsx|go|rb|php|cpp|cs|jsp|jspx|xml|html|htm|"
        r"conf|json|yml|yaml|md)\b",
        re.I,
    )
    # vfix4: 多行结构化 JSON 列表/字段边界分隔（可选行尾引号/闭括号+逗号+
    # 换行缩进+下一条目/字段起始引号或括号）；支持共享片段从前一字段的逗号
    # 起算（如 8b0a97f1 Recon 样本 `,\n  "file_path": ...`）。
    _STRUCTURED_LIST_SPLIT_RE = re.compile(
        r'(?:"[ \t]*[}\]]?[ \t]*)?,[ \t]*\r?\n[ \t]+["{\[]'
    )

    def _build_scan_context(
        self, text: str, anchor: Optional[int] = None
    ) -> Dict[str, Any]:
        """一次性计算局部扫描上下文（阻塞2 性能修复）。

        vfix5b：此前每个 F2 候选配对都在全文上重新 finditer / rfind / count，
        O(W²·n) 导致大文本检测秒级阻塞事件循环。现在每次 _detect_output_degeneracy
        （或直接调用豁免方法的测试）按局部窗口（尾窗 500 + 回溯 2048）一次性
        计算 Action 头/协议边界索引；所有 line/fence/action/count 查询都限定到
        [lo, hi] 内，配对阶段只做局部窗口/二分定位。
        """
        n = len(text)
        span = self.DEGENERACY_SCAN_REGION_CHARS
        if anchor is None:
            lo = max(0, n - span)
            hi = n
        else:
            anchor = max(0, min(n, anchor))
            lo = max(0, anchor - span)
            hi = min(n, anchor + span)
        region = text[lo:hi]
        action_starts = tuple(
            m.start(1) for m in self._ACTION_LINE_RE.finditer(text, lo, hi)
        )
        boundary_starts = tuple(
            m.start() for m in self._ACTION_NEXT_LINE_RE.finditer(text, lo, hi)
        )
        return {
            "lo": lo,
            "hi": hi,
            "region": region,
            "action_starts": action_starts,
            "boundary_starts": boundary_starts,
            "has_action": ("Action:" in region or "Action Input:" in region),
        }

    def _action_block_span_at(
        self, text: str, pos: int, ctx: Optional[Dict[str, Any]] = None
    ) -> Optional[Tuple[int, int, str]]:
        """返回 pos 所属/紧邻 Action 块的 (起, 止, 全文)。

        vfix5b：定位只依赖预计算 context 中的 action/boundary 索引（二分），
        不再对全文跑 finditer；直接测试调用（ctx=None）仅构建 pos 附近局部窗。
        """
        if ctx is None:
            ctx = self._build_scan_context(text, anchor=pos)
        starts = ctx["action_starts"]
        if not starts:
            return None
        boundaries = ctx["boundary_starts"]
        hi = ctx["hi"]

        def _block_end(header: int) -> int:
            first_nl = text.find("\n", header, hi)
            search_from = first_nl + 1 if first_nl != -1 else hi
            idx = bisect_left(boundaries, search_from)
            if idx < len(boundaries):
                return boundaries[idx]
            return hi

        prev_idx = bisect_right(starts, pos + 2) - 1
        prev = starts[prev_idx] if prev_idx >= 0 else None
        nxt_idx = bisect_left(starts, pos)
        nxt = starts[nxt_idx] if nxt_idx < len(starts) else None
        selected = None
        if prev is not None:
            end = _block_end(prev)
            if pos <= end + 2:
                selected = prev
            elif nxt is not None and (nxt - pos) <= 120:
                # prev 块已结束且 pos 落在两动作之间 → 归下一个动作头
                selected = nxt
        elif nxt is not None and (nxt - pos) <= 120:
            selected = nxt
        if selected is None:
            return None
        end = _block_end(selected)
        return selected, end, text[selected:end].strip()

    def _action_block_at(
        self, text: str, pos: int, ctx: Optional[Dict[str, Any]] = None
    ) -> Optional[str]:
        span = self._action_block_span_at(text, pos, ctx)
        return span[2] if span else None

    def _physical_line_at(
        self, text: str, pos: int, ctx: Optional[Dict[str, Any]] = None
    ) -> Tuple[int, int, str]:
        if ctx is None:
            ctx = self._build_scan_context(text, anchor=pos)
        lo, hi = ctx["lo"], ctx["hi"]
        if pos < len(text) and text[pos] == "\n":
            pos += 1
        ls = max(lo, text.rfind("\n", lo, pos) + 1)
        le = text.find("\n", pos, hi)
        if le == -1:
            le = hi
        return ls, le, text[ls:le]

    def _logical_line_at(
        self, text: str, pos: int, ctx: Optional[Dict[str, Any]] = None
    ) -> Tuple[int, int, str]:
        """逻辑行：实际换行与 JSON 字面转义 \\n / \\r 均视为行界（局部窗内）。"""
        if ctx is None:
            ctx = self._build_scan_context(text, anchor=pos)
        lo, hi = ctx["lo"], ctx["hi"]
        if pos < len(text) and text[pos] == "\n":
            pos += 1
        starts = [lo]
        nl = text.rfind("\n", lo, pos)
        if nl != -1:
            starts.append(nl + 1)
        for esc in ("\\n", "\\r"):
            idx = text.rfind(esc, lo, pos)
            if idx != -1:
                starts.append(idx + 2)
        start = max(starts)
        ends = [hi]
        nxt = text.find("\n", pos, hi)
        if nxt != -1:
            ends.append(nxt)
        for esc in ("\\n", "\\r"):
            idx = text.find(esc, pos, hi)
            if idx != -1:
                ends.append(idx)
        end = min(ends)
        if end < start:
            end = hi
        return start, end, text[start:end]

    @staticmethod
    def _count_in_context(ctx: Dict[str, Any], needle: str) -> int:
        """局部窗口内的出现次数（替代 text.count 全文扫描）。"""
        if not needle or len(needle) > 512:
            return 1
        return ctx["region"].count(needle)

    def _is_periodic_cluster(
        self, text: str, first: int, second: int, ctx: Dict[str, Any]
    ) -> bool:
        """同一重复单元连续出现 ≥3 次（同周期簇）→ 真循环。

        vfix5b 阻塞1：同逻辑行/同物理行逐字重复 3/5 次（fenced code 同一行、
        JSON 转义代码串同一行、数字逗号句等）在此直接判真循环，避免落入
        后续 2c/旧结构豁免。仅连续同周期重复才算（并行枚举项/重载方法不满足）。
        """
        period = second - first
        if period <= 0:
            return False
        hi = ctx["hi"]
        chunk = min(period, self.DEGENERACY_LOOP_CONFIRM_LEN)
        if chunk <= 0:
            return False
        copies = 1
        pos = first
        while pos + period + chunk <= hi and (
            text[pos:pos + chunk] == text[pos + period:pos + period + chunk]
        ):
            copies += 1
            pos += period
            if copies >= 3:
                return True
        return False

    _CODE_KEYWORD_RE = re.compile(
        r"(?:^|[\s{;(])(?:public|private|protected|static|final|class|interface"
        r"|return|throw|throws|import|package|void|def|function|if|for|while"
        r"|switch|else|catch|try|@Override)\b"
    )
    _METHOD_CALL_RE = re.compile(r"[A-Za-z_][\w.]*\([^()\n]{0,120}\)")

    def _in_code_context(
        self, text: str, pos: int, ctx: Optional[Dict[str, Any]] = None
    ) -> bool:
        """pos 是否处于代码块 / 转义 JSON 代码串 / JSON 字段行上下文（vfix5）。

        vfix5b：rfind/find/count 全部限定在局部扫描窗口内（不再全文扫描）。
        仅用于 F2 结构化豁免：正常散文重复不得借代码上下文逃逸（d3 真循环
        样本 28/30 的散文引用行不满足：行 1 无 JSON/代码结构）。
        """
        if ctx is None:
            ctx = self._build_scan_context(text, anchor=pos)
        lo, hi = ctx["lo"], ctx["hi"]
        idx = text.rfind("```", lo, pos)
        if idx != -1:
            after = text[idx + 3:idx + 16]
            if after[:1] and after[:1] not in "\r\n":
                if text.find("```", pos, hi) != -1:
                    return True
        near = text[max(lo, pos - 16):min(hi, pos + 16)]
        if "```" in near:
            return True
        _, _, line = self._physical_line_at(text, pos, ctx)
        lit_n = line.count("\\n") + line.count("\\r")
        lit_q = line.count('\\"')
        if lit_n >= 2 and any(ch in line for ch in "{}();"):
            return True
        if lit_q >= 2 and any(ch in line for ch in "{}();:"):
            if '":' in line or "\\n" in line or '\\"' in line:
                return True
        stripped = line.lstrip()
        if stripped.startswith(("{", "[", '"', "<")) and (
            '":' in line or ("<" in line and ">" in line)
        ):
            return True
        if self._CODE_KEYWORD_RE.search(line) and any(ch in line for ch in "{}();"):
            return True
        if any(ch in line for ch in "{}") and ";" in line:
            return True
        return False

    @staticmethod
    def _common_suffix_len(a: str, b: str) -> int:
        n = 0
        lim = min(len(a), len(b))
        while n < lim and a[len(a) - 1 - n] == b[len(b) - 1 - n]:
            n += 1
        return n

    def _is_benign_structured_repetition(
        self, text: str, first: int, second: int,
        ctx: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """vfix3: F2 结构化模板豁免（Action 协议头 / JSON 字段 / 代码字面量 / 路径列表）。

        vfix5 扩展（8b0a/77d3 实盘 63 样本回放）：
        - 多 Action 块：按命中点所属 Action 块比较（不同块参数不同 → 合法并行；
          同块内容逐字相同 → 真循环；同一块内参数中段共享 → 交给代码/JSON 规则）；
        - 代码/JSON 上下文重复：两处逻辑行/前缀不同 → 结构模板；逻辑行逐字
          相同且非样板 → 先判真循环 False（阻塞1修复）；
        - 跨物理行不同内容的共享技术片段（方法签名含括号 / 文件扩展名 / 数字索引
          枚举）→ 结构模板（阻塞1修复：统一要求 ls1 != ls2 且 line1 != line2）；
        - 2c 之前先判 cont >= 72 真循环守卫；局部扫描 context 防全文性能灾难。

        真周期循环（完整相同 Action 块反复、长连续相同片段、同周期重复 >=3 次）
        仍返回 False。
        """
        if ctx is None:
            ctx = self._build_scan_context(text, anchor=min(first, second))
        floor, hi = ctx["lo"], ctx["hi"]
        seg = text[first:min(hi, first + self.DEGENERACY_LOOP_CONFIRM_LEN)]
        # 1) ReAct 多动作块：不同块参数不同 → 合法并行；不同块完整块相同 → 真循环
        if ctx["has_action"]:
            span1 = self._action_block_span_at(text, first, ctx)
            span2 = self._action_block_span_at(text, second, ctx)
            if span1 is not None and span2 is not None:
                if span1[0] != span2[0]:
                    return span1[2] != span2[2]
        # 2) 延续长度 / 物理行锚点（限定局部窗口）
        cont = 0
        limit = min(len(text) - first, len(text) - second, 96)
        while cont < limit and text[first + cont] == text[second + cont]:
            cont += 1
        ls1, _ = self._line_anchor(text, first, floor)
        ls2, _ = self._line_anchor(text, second, floor)
        le1 = text.find("\n", ls1, hi)
        le2 = text.find("\n", ls2, hi)
        line1 = text[ls1:le1 if le1 != -1 else hi]
        line2 = text[ls2:le2 if le2 != -1 else hi]
        # 阻塞1：两物理行逐字相同且非样板（不同行）、且该整行局部窗出现 >=3 次
        # → 先判真循环 False（3/5 次重复反例必命中；2 次引用同一代码行仍走上下文）。
        if (
            ls1 != ls2
            and line1 == line2
            and not self._BOILERPLATE_LINE_RE.match(line1)
            and self._count_in_context(ctx, line1) >= 3
        ):
            return False
        # 阻塞1：同一重复单元连续出现 >=3 次（同周期簇）→ 真循环 False，
        # 覆盖同逻辑行/同物理行的 fenced code、JSON 转义代码串、数字逗号句。
        if self._is_periodic_cluster(text, first, second, ctx):
            return False
        # 2a 多行结构化列表/条目共享后缀：不同行且行内容不同，跨条目分隔 → 列表
        if cont and "\n" in text[first:first + cont] and ls1 != ls2:
            if (
                line1 != line2
                and self._STRUCTURED_LIST_SPLIT_RE.search(
                    text[first:first + cont]
                )
            ):
                return True
        # 2b 代码/JSON 上下文：两处逻辑行不同或局部前缀不同 → 重载/分支/引用片段；
        #    逻辑行逐字相同且非样板（不同位置）→ 先判真循环 False。
        if self._in_code_context(text, first, ctx) and self._in_code_context(
            text, second, ctx
        ):
            lstart1, _, lline1 = self._logical_line_at(text, first, ctx)
            lstart2, _, lline2 = self._logical_line_at(text, second, ctx)
            pfx1 = text[max(floor, first - 64):first]
            pfx2 = text[max(floor, second - 64):second]
            if (
                lstart1 != lstart2
                and lline1 == lline2
                and lline1
                and not self._BOILERPLATE_LINE_RE.match(lline1)
                and self._count_in_context(ctx, lline1) >= 3
            ):
                return False
            if lline1 == lline2 and lstart1 == lstart2 and cont >= 72:
                return False
            if lline1 != lline2:
                return True
            if pfx1 != pfx2 and not (
                lstart1 != lstart2
                and self._count_in_context(ctx, lline1) >= 3
            ):
                return True
        # 阻塞1：cont >= 72 真循环守卫提前到 2c 之前（防 2c 先豁免长延续）。
        if cont >= 72:
            return False
        # 2c 共享技术片段：所有规则统一要求跨物理行且行内容不同（阻塞1修复）
        if ls1 != ls2 and line1 != line2:
            shared_ext = text[first:first + max(cont, self.DEGENERACY_LOOP_MIN)]
            if self._STRUCTURED_FILE_EXT_RE.search(shared_ext):
                return True
            if self._METHOD_CALL_RE.search(shared_ext):
                return True
            digits = sum(ch.isdigit() for ch in shared_ext)
            if digits >= 3 and (
                shared_ext.count(",") >= 2
                or shared_ext.count('"') >= 2
                or shared_ext.count("'") >= 2
            ):
                return True
        # 3) 旧短前缀模板豁免（局部上下文）
        ctx1 = text[max(floor, first - 25): min(hi, first + 75)]
        ctx2 = text[max(floor, second - 25): min(hi, second + 75)]
        if "\\n" in seg or "{\\n" in ctx1 or "{\\n" in ctx2:
            return True
        if self._STRUCTURED_JSON_FIELD_RE.search(seg):
            return True
        if sum(seg.count(ch) for ch in "(){}[]=;") >= 3:
            return True
        ctx_punct1 = sum(ctx1.count(ch) for ch in "(){}[]=;")
        ctx_punct2 = sum(ctx2.count(ch) for ch in "(){}[]=;")
        if ctx_punct1 >= 4 and ctx_punct2 >= 4:
            return True
        if re.search(r"(?:[A-Za-z_]\w*\.){2,}[A-Za-z_]\w*", seg):
            return True
        if re.search(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){2,}", seg):
            return True
        if self._STRUCTURED_FILE_EXT_RE.search(seg):
            return True
        return False

    def _is_benign_repetition(
        self, text: str, first: int, second: int,
        ctx: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """P10 步骤 1：F2 良性重复形态判定（vfix5b：行锚点/行切片限局部窗口）。

        - 同一物理行内重复：真循环，不豁免；
        - 跨行且两处列偏移相同：整行相同 → 仅 import/include 样板行豁免
          （该整行在尾窗口出现 ≥8 行时不豁免，仍判 F2）；
          行后缀分歧（仅共享前缀）→ 编号枚举/列表，豁免；
        - 跨行但列偏移不同：共享 ≥25 字行尾公共后缀（编号枚举/统计尾巴）→
          豁免；否则命中。
        位置恰在 '\\n' 上时视为下一物理行的起点（跨行边界片段）。
        """
        if ctx is None:
            ctx = self._build_scan_context(text, anchor=min(first, second))
        floor, hi = ctx["lo"], ctx["hi"]
        ls1, off1 = self._line_anchor(text, first, floor)
        ls2, off2 = self._line_anchor(text, second, floor)
        if ls1 == ls2:
            return False
        le1 = text.find("\n", ls1, hi)
        if le1 == -1:
            le1 = hi
        le2 = text.find("\n", ls2, hi)
        if le2 == -1:
            le2 = hi
        line1 = text[ls1:le1]
        line2 = text[ls2:le2]
        if line1 == line2 and self._BOILERPLATE_LINE_RE.match(line1):
            # Fix-3：统计该整行在尾窗口（tail500，与 F2 扫描同窗）的出现
            # 次数——≥8 行的样板重复超出结构声明现实形态，不豁免。
            win_start = max(0, len(text) - 500)
            count = sum(
                1 for ln in text[win_start:].split("\n") if ln == line1
            )
            return count < self.BOILERPLATE_REPEAT_MAX
        if line1 == line2:
            return False
        # vfix5：跨行两行内容不同但共享 ≥25 字行尾公共后缀 → 结构模板豁免。
        if self._common_suffix_len(line1, line2) >= self.DEGENERACY_LOOP_MIN:
            return True
        if off1 != off2:
            return False
        return True

    @staticmethod
    def _line_anchor(text: str, pos: int, floor: int = 0) -> Tuple[int, int]:
        """返回 (物理行起点, 列偏移)；pos 恰在 '\\n' 上视为下一行起点。
        floor 限定回溯范围（局部窗口），不改变小文本/直接测试语义。
        """
        if pos < len(text) and text[pos] == "\n":
            return pos + 1, 0
        line_start = text.rfind("\n", floor, pos) + 1
        if line_start < floor:
            line_start = floor
        return line_start, pos - line_start

    # ============ X1/X2/X3：tool_calls 通道健壮化（2026-09-27） ============
    # 生产实证（任务 2ccc598a/059300c9）：sglang qwen3_coder parser 流式分片
    # 概率性损坏 tool_calls（name 混入空格如 "ve rification"、arguments 丢失/
    # 半截 JSON），而蓝鉴四类 agent 的 tool_calls 通道只认 submit_findings
    # 终态（recon 完全缺失）——中间工具与收口 findings 全部落空。

    def _parse_tool_call_arguments(self, arguments: Any) -> Optional[Dict[str, Any]]:
        """X2：tool_calls arguments 解析，坏 JSON 用 json-repair 抢救。

        dict 直返；字符串先 json.loads，失败走 AgentJsonParser.repair_with_library
        （修复半截/损坏 JSON——生产实证 submit_findings 的 findings 全集因半截
        JSON 丢失，模型深挖数十轮成果在提交一步归零）；均失败返回 None。
        """
        if isinstance(arguments, dict):
            return arguments
        if not (isinstance(arguments, str) and arguments.strip()):
            return None
        try:
            parsed = json.loads(arguments)
            return parsed if isinstance(parsed, dict) else None
        except (json.JSONDecodeError, ValueError):
            pass
        try:
            from app.services.agent.json_parser import AgentJsonParser

            repaired = AgentJsonParser.repair_with_library(arguments)
            if isinstance(repaired, dict):
                logger.info(
                    f"[{self.name}] tool_calls arguments 损坏，json-repair 抢救成功 "
                    f"({len(arguments)} chars)"
                )
                return repaired
        except Exception as e:  # 抢救失败降级，不掩盖原始路径
            logger.debug(f"[{self.name}] json-repair 抢救失败: {e}")
        return None

    def _repair_tool_call_name(self, name: str, known: Any) -> str:
        """X3：tool_calls function.name 损坏修复。

        sglang parser 分片错位实测产生 "ve rification"（名字中间插空格）。
        去空格/下划线归一后与已知工具名匹配；无法修复原样返回（交由调用方
        的 unknown 分类/nudge 自愈）。
        """
        name = (name or "").strip()
        if not name:
            return ""
        known_list = [k for k in (known or []) if k]
        if name in known_list:
            return name
        compact = name.replace(" ", "").replace("_", "").lower()
        for cand in known_list:
            if compact == str(cand).replace("_", "").lower():
                logger.info(f"[{self.name}] tool_calls 函数名损坏已修复: '{name}' -> '{cand}'")
                return cand
        return name

    def record_empty_round(self) -> bool:
        """记录一次空响应轮，返回是否触发止损。

        仅 truncated 形态（finish_reason=length 且正文空——思考流耗尽输出预算）
        计入连续计数；reasoning_only / other 等其他形态不计入也不打断计数
        （沿用既有累计 5 次上限兜底）。止损返回 True 后由调用方终止重试。
        """
        kind = getattr(self, "_last_empty_kind", None)
        if kind not in ("truncated", "degenerate"):
            return False
        self._truncated_empty_streak = getattr(self, "_truncated_empty_streak", 0) + 1
        return self._truncated_empty_streak >= self.TRUNCATED_EMPTY_STOP_LIMIT

    def reset_empty_streak(self) -> None:
        """非空轮（正常产出正文/工具调用）调用：重置连续 truncated 计数。"""
        self._truncated_empty_streak = 0

    @staticmethod
    def _is_overload_suspected(usage: Any) -> bool:
        """P5-3（2026-10-04）：usage 全 0/缺失 = 调用未达模型（服务过载
        abort/瞬时故障），区别于真实生成后截断。生产实证 1fe2d9ce：
        过载轮 prompt=0/compl=0。"""
        if not usage:
            return True
        try:
            return not (usage.get("prompt_tokens") or usage.get("completion_tokens"))
        except AttributeError:
            return True

    @staticmethod
    def _empty_response_backoff(attempt: int) -> int:
        """P5-1（2026-10-04）：空响应救援退避秒数。过载窗口通常 <2 分钟，
        退避拉开空响应间隔扛过窗口（1→15s、2→30s、≥3→60s 封顶）。"""
        return min(15 * (2 ** max(0, attempt - 1)), 60)

    # P9-1c：漏参/参数形状错误模式组（替换原单正则）。
    # ① positional / keyword-only 子句（单/复数，复数全参数捕获）
    _MISSING_ARG_CLAUSE = re.compile(
        r"missing \d+ required (?:positional|keyword-only) arguments?:\s*"
        r"((?:'[^']+'(?:\s*(?:and|,)\s*)?)+)"
    )
    # ② 参数发成字符串：'str' object has no attribute '...'（P9-3 引导）
    _STR_NO_ATTR_PATTERN = re.compile(r"'str' object has no attribute '(\w+)'")
    # ③ R1 中文「必填参数缺失: X」
    _R1_CN_MISSING_PATTERN = re.compile(r"必填参数缺失[:：]\s*([A-Za-z_]\w*)")

    @staticmethod
    def _enhance_missing_arg_error(error_text: str) -> str:
        """P4/P9-1c：漏参错误精准引导（模式组：positional/keyword-only/
        str 形状/R1 中文）。

        命中任一模式时点名缺失参数（复数全部列出）并给出完整 JSON 对象
        修正示例。开头短路：文本已含 R1/本函数自产特征（「参数示例」或
        「参数必须是完整 JSON 对象」）时原样返回，杜绝双份指引。
        """
        text = error_text or ""
        if "参数示例" in text or "参数必须是完整 JSON 对象" in text:
            return text

        missing: List[str] = []
        m = BaseAgent._MISSING_ARG_CLAUSE.search(text)
        if m:
            missing = re.findall(r"'([^']+)'", m.group(1))
        if not missing:
            m = BaseAgent._R1_CN_MISSING_PATTERN.search(text)
            if m:
                missing = [m.group(1)]

        is_str_shape = bool(BaseAgent._STR_NO_ATTR_PATTERN.search(text))

        if not missing and not is_str_shape:
            return text

        if missing:
            fields = ", ".join(f"`{name}`" for name in missing)
            example = "{" + ", ".join(
                f'"{name}": "<实际值>"' for name in missing
            ) + "}"
            detail = (
                f"本次调用参数缺失（缺少必需参数 {fields}）。"
                "参数必须是完整 JSON 对象，包含全部必需字段，"
                "禁止空参数或省略字段。"
                f"参数示例：{example}。"
                "若无法确定取值，请先用 list_files/search_code 获取上下文。"
            )
        else:
            detail = (
                "本次调用的参数应是 JSON 对象，却被发成了字符串（或错误类型），"
                "工具无法从中读取字段。参数必须是完整 JSON 对象，"
                '参数示例：{"参数名": "参数值", ...}。请重新调用本工具。'
            )
        return f"{text}\n\n🎯 **精准修正指引**：{detail}"

    async def execute_tool(self, tool_name: str, tool_input: Dict) -> str:
        """
        统一的工具执行方法 - 支持取消和超时

        Args:
            tool_name: 工具名称
            tool_input: 工具参数

        Returns:
            工具执行结果字符串
        """
        # 🔥 在执行工具前检查取消
        if self.is_cancelled:
            return "⚠️ 任务已取消"

        tool = self.tools.get(tool_name)

        if not tool:
            # P12 Wave1.1：submit_findings 是终态交卷语义而非日常工具——文本
            # 协议降级时（能力探测 tools=true 但函数调用不稳定）模型会以
            # `Action: submit_findings` 文本形态提交，此处返回定向引导改用
            # Final Answer 文本协议，而非泛化「可用工具」清单（8a3a713f
            # seq3419 实证：泛化清单让模型在两种协议间反复撞墙）。
            if tool_name == "submit_findings":
                return (
                    "提示: submit_findings 为终态提交动作，请改用文本协议交卷——"
                    '输出 `Final Answer: {"findings": [...], "summary": "..."}`'
                    "（findings 为候选数组，低置信候选 confidence 0.1-0.7 并设 "
                    "needs_verification=true）。"
                )
            return f"错误: 工具 '{tool_name}' 不存在。可用工具: {list(self.tools.keys())}"

        import time
        start = time.time()
        try:
            self._tool_calls += 1
            # REQ-CM-4: sandbox_exec 网络受限死循环防护（执行前拦截，Verification 特有）
            if tool_name == "sandbox_exec":
                cap_block = getattr(self, "_block_network_capped", None)
                if cap_block is not None:
                    blocked = await cap_block(tool_input)
                    if blocked:
                        return blocked
            await self.emit_tool_call(tool_name, tool_input)

            # 🔥 根据工具类型设置不同的超时时间
            tool_timeouts = {
                "semgrep_scan": 120,      # 外部扫描工具需要更长时间
                "bandit_scan": 90,
                "gitleaks_scan": 60,
                "npm_audit": 90,
                "safety_scan": 60,
                "osv_scanner": 60,
                "trufflehog_scan": 90,
                "sandbox_exec": 60,
                "php_test": 30,
                "command_injection_test": 30,
                "sql_injection_test": 30,
                "xss_test": 30,
            }
            # 🔥 使用用户配置的默认工具超时时间
            default_tool_timeout = self._timeout_config.get('tool_timeout', 60)
            timeout = tool_timeouts.get(tool_name, default_tool_timeout)

            # 🔥 使用 asyncio.wait_for 添加超时控制，同时支持取消
            async def execute_with_cancel_check():
                """包装工具执行，定期检查取消状态"""
                # 创建工具执行任务
                execute_task = asyncio.create_task(tool.execute(**tool_input))
                _heartbeat_counter = 0

                try:
                    # 使用循环定期检查取消状态
                    while not execute_task.done():
                        if self.is_cancelled:
                            execute_task.cancel()
                            try:
                                await execute_task
                            except asyncio.CancelledError:
                                pass
                            raise asyncio.CancelledError("任务已取消")

                        # 等待任务完成或超时检查间隔
                        try:
                            return await asyncio.wait_for(
                                asyncio.shield(execute_task),
                                timeout=0.5  # 每0.5秒检查一次取消状态
                            )
                        except asyncio.TimeoutError:
                            # Fix: 每 15 秒推送一次 tool_progress 心跳，防止前端误判断连
                            _heartbeat_counter += 1
                            if _heartbeat_counter % 30 == 0:  # 0.5s * 30 = 15s
                                elapsed = int((time.time() - start))
                                await self.emit_event(
                                    "info",
                                    f"⏳ {tool_name} 执行中... ({elapsed}s)"
                                )
                            continue  # 继续循环检查

                    return await execute_task
                except asyncio.CancelledError:
                    if not execute_task.done():
                        execute_task.cancel()
                    raise

            try:
                result = await asyncio.wait_for(
                    execute_with_cancel_check(),
                    timeout=timeout
                )
            except asyncio.TimeoutError:
                duration_ms = int((time.time() - start) * 1000)
                await self.emit_tool_result(tool_name, f"超时 ({timeout}s)", duration_ms)
                # Task 14：超时的工具调用同样落 trace（success=False）
                self._trace_tool_call(
                    tool_name, tool_input, f"工具执行超时 ({timeout}s)", duration_ms, False
                )
                return f"⚠️ 工具 '{tool_name}' 执行超时 ({timeout}秒)，请尝试其他方法或减小操作范围。"
            except asyncio.CancelledError:
                duration_ms = int((time.time() - start) * 1000)
                await self.emit_tool_result(tool_name, "已取消", duration_ms)
                return "⚠️ 任务已取消"

            duration_ms = int((time.time() - start) * 1000)
            # 🔥 修复：确保传递有意义的结果字符串，避免 "None"
            result_preview = str(result.data) if result.data is not None else (result.error if result.error else "")
            await self.emit_tool_result(tool_name, result_preview, duration_ms)

            # sandbox-verification-hard-gate Task 14：工具调用落 trace
            # （成功与业务失败统一在此记录；取消/超时/异常在各自分支记录）
            self._trace_tool_call(
                tool_name, tool_input, result_preview, duration_ms, bool(result.success)
            )

            # REQ-VP-2: sandbox_exec 工具经 execute_tool 包装层发射 sandbox_* 事件，
            # 使 LLM 调用的沙箱执行对前端可见（AgentTool 本身不持有 emit_event）。
            if tool_name == "sandbox_exec":
                await self.emit_event(
                    "sandbox_exec",
                    "🐳 sandbox_exec 工具调用",
                    finding_id=tool_input.get("finding_id") or "",
                    metadata={"command": str(tool_input.get("command", ""))[:500]},
                )
                _sb_exit = (result.metadata or {}).get("exit_code", -1)
                await self.emit_event(
                    "sandbox_result",
                    f"沙箱执行结果 exit={_sb_exit}",
                    finding_id=tool_input.get("finding_id") or "",
                    metadata={"exit_code": _sb_exit, "evidence_summary": result_preview[:2000]},
                )

            # 🔥 工具执行后再次检查取消
            if self.is_cancelled:
                return "⚠️ 任务已取消"

            if result.success:
                output = str(result.data)

                # 包含 metadata 中的额外信息
                if result.metadata:
                    if "issues" in result.metadata:
                        output += f"\n\n发现的问题:\n{json.dumps(result.metadata['issues'], ensure_ascii=False, indent=2)}"
                    if "findings" in result.metadata:
                        output += f"\n\n发现:\n{json.dumps(result.metadata['findings'][:10], ensure_ascii=False, indent=2)}"

                # 截断过长输出
                # 上限 50000，与 emit_tool_result 和沙箱源头对齐，确保 LLM 能看到完整沙箱输出
                if len(output) > 50000:
                    output = output[:50000] + f"\n\n... [输出已截断，共 {len(str(result.data))} 字符]"
                return output
            else:
                # 🔥 输出详细的错误信息，包括原始错误
                _error_detail = self._enhance_missing_arg_error(str(result.error or ""))
                error_msg = f"""⚠️ 工具执行失败

**工具**: {tool_name}
**参数**: {json.dumps(tool_input, ensure_ascii=False, indent=2) if tool_input else '无'}
**错误**: {_error_detail}

请根据错误信息调整参数或尝试其他方法。"""
                return error_msg

        except asyncio.CancelledError:
            logger.info(f"[{self.name}] Tool '{tool_name}' execution cancelled")
            return "⚠️ 任务已取消"
        except Exception as e:
            import traceback
            logger.error(f"Tool execution error: {e}")
            # Task 14：异常的工具调用也落 trace（success=False）
            self._trace_tool_call(
                tool_name,
                tool_input,
                f"{type(e).__name__}: {e}",
                int((time.time() - start) * 1000),
                False,
            )
            # 🔥 输出完整的原始错误信息，包括堆栈跟踪
            error_msg = f"""❌ 工具执行异常

**工具**: {tool_name}
**参数**: {json.dumps(tool_input, ensure_ascii=False, indent=2) if tool_input else '无'}
**错误类型**: {type(e).__name__}
**错误信息**: {self._enhance_missing_arg_error(str(e))}
**堆栈跟踪**:
```
{traceback.format_exc()}
```

请分析错误原因，可能需要：
1. 检查参数格式是否正确
2. 尝试使用其他工具
3. 如果是权限或资源问题，跳过该操作"""
            return error_msg

    # ============ 审计追踪写点（sandbox-verification-hard-gate Task 14）============
    # trace_manager 由 OrchestratorAgent 创建并注入（None=审计追踪关闭）。
    # 所有写点一律 try/except 非致命：trace 仅服务审查，写失败只记 warning，
    # 绝不得影响工具执行/LLM 调用主流程。

    def _trace_tool_call(
        self,
        tool_name: str,
        tool_input: Dict[str, Any],
        output: Any,
        duration_ms: int,
        success: bool,
    ) -> None:
        """一次工具调用落审计追踪（每工具调用一次，非每事件）。"""
        tm = getattr(self, "trace_manager", None)
        if not tm:
            return
        try:
            # 入参摘要：标量原样保留，长文本截断到 200 字符（trace 文件大小可控）
            params: Dict[str, Any] = {}
            for k, v in (tool_input or {}).items():
                if isinstance(v, (int, float, bool)) or v is None:
                    params[k] = v
                else:
                    s = str(v)
                    params[k] = s if len(s) <= 200 else s[:200] + "...[truncated]"
            tm.add_tool_call(
                tool_name=tool_name,
                input_params=params,
                output=str(output)[:500],
                duration_ms=int(duration_ms or 0),
                success=bool(success),
            )
        except Exception as e:
            logger.warning(f"[{self.name}] trace add_tool_call 失败（非致命）: {e}")

    def _trace_llm_call(
        self,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        duration_ms: int,
        truncated: bool,
    ) -> None:
        """一轮 LLM 调用落审计追踪（每轮一次，非每 chunk）。"""
        tm = getattr(self, "trace_manager", None)
        if not tm:
            return
        try:
            model = getattr(getattr(self.llm_service, "config", None), "model", "unknown")
            tm.add_llm_call(
                model=str(model),
                prompt_tokens=int(prompt_tokens or 0),
                completion_tokens=int(completion_tokens or 0),
                duration_ms=int(duration_ms or 0),
                purpose=f"{self.config.name}#iter{self._iteration}",
                truncated=bool(truncated),
            )
        except Exception as e:
            logger.warning(f"[{self.name}] trace add_llm_call 失败（非致命）: {e}")

    def get_tools_description(self) -> str:
        """生成工具描述文本（用于 prompt）"""
        tools_info = []
        for name, tool in self.tools.items():
            if name.startswith("_"):
                continue
            desc = f"- {name}: {getattr(tool, 'description', 'No description')}"
            tools_info.append(desc)
        return "\n".join(tools_info)
