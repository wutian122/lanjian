#!/usr/bin/env python3
"""自动验证 golden 集评测门禁（2026-12-30）。

用法（backend 目录下）：
    .venv/bin/python scripts/eval_verification_golden.py [--min-accuracy 0.95]

对 tests/agent/fixtures/verification_golden_tomcat.json 的 8 条 Tomcat findings
走真实状态机（前提/缓解门 + 动态证据）后输出：
    exact_status_accuracy / binary_accuracy / precision / recall
任一指标 < 阈值（默认 0.95）→ exit 1，可作为 CI/发布门禁。
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.services.agent.agents.verification import VerificationAgent  # noqa: E402

FIXTURE = ROOT / "tests" / "agent" / "fixtures" / "verification_golden_tomcat.json"


class _Cfg:
    name = "Verification"


def _eval_case(case):
    agent = VerificationAgent.__new__(VerificationAgent)
    agent.config = _Cfg()
    agent._sandbox_attempts = []
    agent._runtime_attempts_by_finding_id = {}
    agent._project_root = None
    finding = dict(case["finding"])
    finding["_source_text"] = case["source_text"]
    finding["_config_text"] = case["config_text"]
    finding["_related_source_text"] = case["related_source_text"]
    finding["sandbox_attempts"] = list(case["sandbox_attempts"])
    return agent._normalize_verification_outcome(finding)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--min-accuracy", type=float, default=0.95)
    args = parser.parse_args()
    cases = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]
    exact = tp = fp = tn = fn = 0
    rows = []
    for case in cases:
        out = _eval_case(case)
        status = out["verification_status"]
        ok_exact = status == case["expected_status"]
        exact += int(ok_exact)
        predicted_real = status in ("confirmed", "conditional_confirmed")
        truth = bool(case["truth_real"])
        if predicted_real and truth:
            tp += 1
        elif predicted_real and not truth:
            fp += 1
        elif not predicted_real and not truth:
            tn += 1
        else:
            fn += 1
        rows.append((case["case_id"], case["expected_status"], status, ok_exact, truth, predicted_real))
    total = len(cases)
    exact_accuracy = exact / total if total else 0.0
    binary_accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    print(f"cases={total} exact={exact} tp={tp} fp={fp} tn={tn} fn={fn}")
    print(
        f"exact_status_accuracy={exact_accuracy:.4f} "
        f"binary_accuracy={binary_accuracy:.4f} "
        f"precision={precision:.4f} recall={recall:.4f}"
    )
    for row in rows:
        print("  PASS" if row[3] else "  FAIL", row)
    if min(exact_accuracy, binary_accuracy, precision, recall) < args.min_accuracy:
        print(f"GATE FAIL: metric < {args.min_accuracy}")
        return 1
    print("GATE PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
