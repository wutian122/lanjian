"""死配置清理回归：覆盖率/Fusion 开关无任何代码消费，已从 Settings 与 env.example 删除。

清理项：覆盖率三配置 + 同块 8 个 Fusion 配置 + CONTROLS_ENABLED。
若后续需恢复某开关，必须同步接入真实消费点并移除本测试的对应断言。
"""
import inspect
from pathlib import Path

DEAD_SETTINGS = [
    "ENABLE_COVERAGE_TRACKING",
    "COVERAGE_TERMINATION_THRESHOLD",
    "COVERAGE_MIN_FINDINGS",
    "ENABLE_ANTI_HALLUCINATION",
    "ENABLE_AGENT_CONTRACT",
    "ENABLE_CONTROL_DRIVEN_AUDIT",
    "ENABLE_ATTACK_CHAINS",
    "ENABLE_FP_KILL_SWITCH",
    "AGENT_MAX_TURNS",
    "DEEP_AUDIT_R1_TURNS",
    "DEEP_AUDIT_R2_TURNS",
]


def test_settings_have_no_dead_fusion_fields():
    from app.core.config import Settings

    fields = set(Settings.model_fields)
    source = inspect.getsource(Settings)
    for name in DEAD_SETTINGS:
        assert name not in fields, f"{name} 不应再定义为 Settings 字段"
        assert name not in source, f"{name} 不应残留于 Settings 定义源码"


def test_env_example_has_no_dead_fusion_keys():
    env_example = Path(__file__).resolve().parents[1] / "env.example"
    text = env_example.read_text(encoding="utf-8")
    for key in DEAD_SETTINGS + ["CONTROLS_ENABLED"]:
        assert key not in text, f"{key} 不应残留于 env.example"
