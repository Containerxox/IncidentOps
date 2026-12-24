"""보고서용 구조화 기록 조회: 실패해도 빈 값이고 승인 절차에 영향이 없다."""

from __future__ import annotations

import json

from fakes import FakeJournal
from ioevent import journal


def rec(kind: str, content: object) -> dict:
    return {"recordId": kind, "recordType": kind, "content": content}


def test_records_are_grouped_by_type() -> None:
    client = FakeJournal([[rec("investigation_summary", json.dumps({"symptoms": []})), rec("finding", {"id": "f1"}),
                           rec("finding", {"id": "f2"}), rec("mitigation_summary", {"mitigation_summary": {"action": "a"}}),
                           rec("message", {"x": 1})]])
    out = journal.fetch_report_records(client, "space", "exec")
    assert out["investigation_summary"] == {"symptoms": []} and [f["id"] for f in out["findings"]] == ["f1", "f2"]
    assert out["mitigation_summary"]["mitigation_summary"]["action"] == "a"
    assert [c["recordType"] for c in client.calls] == list(journal.REPORT_TYPES)


def test_failures_return_empty() -> None:
    assert journal.fetch_report_records(FakeJournal(error=RuntimeError("x")), "space", "exec") == {}
    assert journal.fetch_report_records(FakeJournal([[rec("finding", "not json")]]), "space", "exec") == {}
    assert journal.fetch_report_records(FakeJournal(), "space", None) == {}
