"""
evidence_level / poc_generated / dynamic_verified API 与报告契约（2026-12-31）.

与 verification.py 专家约定：
- finding 的 evidence_level（字符串分级）由 verification 引擎落库到
  verification_result JSON（不改 DB schema）；API 侧存在即输出，无则 null.
- 区分 poc_generated（有 poc_code）与 dynamic_verified
  （verification_status ∈ {confirmed, conditional_confirmed}），
  避免「有 PoC = 已验证」误导.
"""
from datetime import UTC, datetime
from types import SimpleNamespace

from app.api.v1.endpoints import agent_tasks
from app.api.v1.endpoints.agent_tasks import (
    AgentFindingResponse,
    _save_findings,
    generate_audit_report,
)
from app.models.agent_task import AgentFinding, VerificationStatus


def _finding_obj(**overrides):
    base = dict(
        id="f-1",
        task_id="t-1",
        vulnerability_type="sql_injection",
        severity="high",
        title="SQL 注入",
        description="desc",
        file_path="app/db.py",
        line_start=10,
        line_end=10,
        code_snippet=None,
        is_verified=True,
        status="verified",
        suggestion=None,
        ai_confidence=0.9,
        verification_status=VerificationStatus.CONFIRMED,
        verification_result={"evidence_level": "dynamic"},
        verification_method="poc-rerun",
        poc_code="print('poc')",
        has_poc=True,
        poc_description=None,
        poc_steps=None,
        sandbox_attempts=[],
        created_at=datetime.now(UTC),
    )
    base.update(overrides)
    return AgentFinding(**base)


class TestFindingResponseEvidenceFields:
    def test_orm_finding_exposes_evidence_level_and_distinguishes_poc(self):
        finding = _finding_obj()
        resp = AgentFindingResponse.model_validate(finding)
        assert resp.evidence_level == "dynamic"
        assert resp.poc_generated is True
        assert resp.dynamic_verified is True

    def test_conditional_confirmed_counts_as_dynamic_verified(self):
        finding = _finding_obj(
            verification_status=VerificationStatus.CONDITIONAL_CONFIRMED,
            is_verified=True,
            verification_result={"evidence_level": "conditional"},
        )
        resp = AgentFindingResponse.model_validate(finding)
        assert resp.dynamic_verified is True
        assert resp.evidence_level == "conditional"

    def test_static_candidate_with_poc_is_not_dynamic_verified(self):
        """候选/静态确认有 PoC 代码，但不是动态已验证——避免有 PoC=已验证误导."""
        finding = _finding_obj(
            verification_status=VerificationStatus.STATIC_CONFIRMED,
            is_verified=False,
            verification_result={"evidence_level": "static"},
            poc_code="STATIC_POC_CODE = True",
            has_poc=True,
        )
        resp = AgentFindingResponse.model_validate(finding)
        assert resp.evidence_level == "static"
        assert resp.poc_generated is True
        assert resp.dynamic_verified is False

    def test_missing_evidence_level_is_null(self):
        for vr in (None, {}, {"method": "poc-rerun"}):
            finding = _finding_obj(
                verification_status=VerificationStatus.NEEDS_CONTEXT,
                is_verified=False,
                verification_result=vr,
                poc_code=None,
                has_poc=False,
            )
            resp = AgentFindingResponse.model_validate(finding)
            assert resp.evidence_level is None
            assert resp.poc_generated is False
            assert resp.dynamic_verified is False

    def test_poc_generated_requires_poc_code_not_just_has_poc(self):
        finding = _finding_obj(poc_code="   ", has_poc=True)
        resp = AgentFindingResponse.model_validate(finding)
        assert resp.poc_generated is False

    def test_dict_input_populates_derived_fields(self):
        data = {
            "id": "f-dict",
            "task_id": "t-1",
            "vulnerability_type": "xss",
            "severity": "medium",
            "title": "XSS",
            "description": None,
            "file_path": "a.py",
            "line_start": 1,
            "line_end": 1,
            "code_snippet": None,
            "is_verified": False,
            "confidence": 0.7,
            "status": "new",
            "verification_status": "static_confirmed",
            "verification_result": {"evidence_level": "static"},
            "poc_code": "payload",
            "created_at": "2026-12-31T00:00:00Z",
        }
        resp = AgentFindingResponse.model_validate(data)
        assert resp.evidence_level == "static"
        assert resp.poc_generated is True
        assert resp.dynamic_verified is False


class _FakeDBAdd:
    def __init__(self):
        self.added = []
        self.committed = False

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        self.committed = True

    async def rollback(self):
        pass


class TestSaveFindingsEvidenceLevel:
    async def test_top_level_evidence_level_persisted_into_verification_result(self):
        db = _FakeDBAdd()
        findings = [{
            "title": "SQL 注入",
            "severity": "high",
            "vulnerability_type": "sql_injection",
            "file_path": "app/db.py",
            "line_start": 42,
            "confidence": 0.9,
            "verification_status": "confirmed",
            "is_verified": True,
            "evidence_level": "dynamic",
        }]
        saved = await _save_findings(db, "task-1", findings)
        assert saved == 1
        added = db.added[0]
        assert added.verification_result is not None
        assert added.verification_result["evidence_level"] == "dynamic"

    async def test_engine_verification_result_evidence_level_also_persisted(self):
        db = _FakeDBAdd()
        findings = [{
            "title": "SSRF",
            "severity": "medium",
            "vulnerability_type": "ssrf",
            "file_path": "app/ssrf.py",
            "line_start": 8,
            "confidence": 0.8,
            "verification_status": "static_confirmed",
            "is_verified": False,
            "verification_result": {"evidence_level": "static_candidate"},
        }]
        saved = await _save_findings(db, "task-1", findings)
        assert saved == 1
        added = db.added[0]
        assert added.verification_result["evidence_level"] == "static_candidate"


class _FakeScalars:
    def __init__(self, items):
        self._items = items

    def all(self):
        return self._items


class _FakeResult:
    def __init__(self, items):
        self._scalars = _FakeScalars(items)

    def scalars(self):
        return self._scalars


class _FakeReportDB:
    def __init__(self, task, project, findings):
        self._task = task
        self._project = project
        self._findings = findings

    async def get(self, model, pk):
        if model.__name__ == "AgentTask":
            return self._task
        return self._project

    async def execute(self, stmt):
        return _FakeResult(self._findings)


def _report_task():
    return SimpleNamespace(
        id="task12345678abcd",
        project_id="proj-1",
        status="completed",
        security_score=70,
        analyzed_files=3,
        total_files=3,
        total_iterations=4,
        tool_calls_count=5,
        tokens_used=1234,
        started_at=None,
        completed_at=None,
        observations=[],
    )


def _report_project():
    return SimpleNamespace(name="演示项目")


def _report_finding(**overrides):
    base = dict(
        id="finding-1",
        title="SQL 注入",
        severity="high",
        vulnerability_type="sql_injection",
        description="desc",
        file_path="app/db.py",
        line_start=42,
        line_end=42,
        code_snippet=None,
        ai_confidence=0.9,
        suggestion="fix",
        fix_code=None,
        is_verified=True,
        has_poc=True,
        poc_code="print('poc')",
        poc_description=None,
        poc_steps=None,
        verification_status=VerificationStatus.CONFIRMED,
        verification_result={"evidence_level": "dynamic"},
        verification_method="poc-rerun",
        sandbox_attempts=[],
        created_at=datetime.now(UTC),
    )
    base.update(overrides)
    return SimpleNamespace(**base)


class TestReportJsonEvidenceFields:
    async def test_report_json_exposes_fields_and_counts(self, monkeypatch):
        monkeypatch.setattr(agent_tasks, "assert_can_access_project", lambda *a, **k: None)
        findings = [
            _report_finding(),
            _report_finding(
                id="finding-2",
                severity="medium",
                vulnerability_type="ssrf",
                is_verified=False,
                verification_status=VerificationStatus.STATIC_CONFIRMED,
                verification_result={"evidence_level": "static"},
                poc_code=None,
                has_poc=True,
            ),
            _report_finding(
                id="finding-3",
                severity="low",
                vulnerability_type="info",
                is_verified=False,
                verification_status=VerificationStatus.NEEDS_CONTEXT,
                verification_result={},
                poc_code="",
                has_poc=False,
            ),
        ]
        db = _FakeReportDB(_report_task(), _report_project(), findings)
        user = SimpleNamespace(role="admin")
        report = await generate_audit_report("task12345678abcd", "json", db, user)

        by_id = {f["id"]: f for f in report["findings"]}
        assert by_id["finding-1"]["evidence_level"] == "dynamic"
        assert by_id["finding-1"]["poc_generated"] is True
        assert by_id["finding-1"]["dynamic_verified"] is True
        assert by_id["finding-2"]["evidence_level"] == "static"
        assert by_id["finding-2"]["poc_generated"] is False  # 无 poc_code
        assert by_id["finding-2"]["dynamic_verified"] is False
        assert by_id["finding-3"]["evidence_level"] is None
        assert by_id["finding-3"]["poc_generated"] is False
        assert by_id["finding-3"]["dynamic_verified"] is False

        summary = report["summary"]
        assert summary["dynamic_verified_findings"] == 1
        assert summary["poc_generated_findings"] == 1

    async def test_markdown_detail_exposes_evidence_fields(self, monkeypatch):
        monkeypatch.setattr(agent_tasks, "assert_can_access_project", lambda *a, **k: None)
        findings = [
            _report_finding(
                verification_result={"evidence_level": "target_causal_confirmed"},
                poc_code="print('poc')",
                verification_status=VerificationStatus.CONFIRMED,
            ),
            _report_finding(
                id="finding-2",
                severity="medium",
                verification_status=VerificationStatus.NEEDS_CONTEXT,
                verification_result={},
                poc_code=None,
                has_poc=False,
            ),
        ]
        db = _FakeReportDB(_report_task(), _report_project(), findings)
        resp = await generate_audit_report("task12345678abcd", "markdown", db, SimpleNamespace(role="admin"))
        md = resp.body.decode("utf-8")
        assert "**证据分级:** `target_causal_confirmed` | PoC 已生成: 是 | 动态已验证: 是" in md
        assert "**证据分级:** `未标注` | PoC 已生成: 否 | 动态已验证: 否" in md
