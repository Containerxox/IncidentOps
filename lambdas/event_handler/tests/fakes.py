"""시험용 가짜 객체: 조건부 쓰기를 흉내 내는 메모리 저장소, journal·승인 요청·Slack."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from botocore.exceptions import ClientError

from ioevent.store import Precondition, Unavailable

GOLDEN = Path(__file__).resolve().parents[3] / "collector" / "internal" / "incident" / "testdata"
AGENT_SPACE = "8f6187a7-0388-4926-8217-3a0fe32f757c"
STATE_KEY = "state/open/dev/pg-dev/parking-guardian/inference-worker/oom.json"


def golden(name: str = "state_v1.json") -> dict[str, Any]:
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


class MemStore:
    """S3 조건부 쓰기 의미(If-Match·If-None-Match, ETag)를 흉내 낸다. 장애 주입 훅을 둔다."""

    def __init__(self) -> None:
        self.objs: dict[str, tuple[bytes, str]] = {}
        self.lock = threading.Lock()
        self.puts: list[str] = []
        self.before_put: Callable[[str, dict[str, Any]], None] | None = None  # 예외를 던지면 그 쓰기가 실패한다
        self.after_get: Callable[[str], None] | None = None
        self.fail_list = False
        self._n = 0

    def seed(self, key: str, value: Any) -> None:
        data = value if isinstance(value, bytes) else (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
        self._n += 1
        self.objs[key] = (data, f'"{self._n}"')

    def json(self, key: str) -> Any:
        return json.loads(self.objs[key][0].decode("utf-8"))

    def get(self, key: str) -> tuple[bytes, str] | None:
        with self.lock:
            v = self.objs.get(key)
        if self.after_get:
            self.after_get(key)
        return v

    def put(self, key: str, data: bytes, *, if_match: str | None = None, if_none_match: bool = False,
            content_type: str = "application/json") -> str:
        if self.before_put:
            self.before_put(key, {"if_match": if_match, "if_none_match": if_none_match, "data": data})
        with self.lock:
            cur = self.objs.get(key)
            if if_none_match and cur is not None:
                raise Precondition(key)
            if if_match is not None and (cur is None or cur[1] != if_match):
                raise Precondition(key)
            self._n += 1
            etag = f'"{self._n}-{hashlib.md5(data).hexdigest()[:6]}"'
            self.objs[key] = (data, etag)
            self.puts.append(key)
            return etag

    def list(self, prefix: str) -> list[str]:
        if self.fail_list:
            raise Unavailable("list")
        with self.lock:
            return sorted(k for k in self.objs if k.startswith(prefix))


def client_error(code: str, status: int, op: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "m"}, "ResponseMetadata": {"HTTPStatusCode": status}}, op)


class FakeJournal:
    """devops-agent list_journal_records 페이지네이터."""

    def __init__(self, pages: list[list[dict[str, Any]]] | None = None, error: Exception | None = None) -> None:
        self.pages = pages if pages is not None else []
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def get_paginator(self, name: str) -> "FakeJournal":
        assert name == "list_journal_records"
        return self

    def paginate(self, **kw: Any):
        self.calls.append(kw)
        if self.error:
            raise self.error
        for p in self.pages:
            yield {"records": copy.deepcopy(p), "nextToken": "t"}


def summary_pages(record_id: str = "rec-1", content: Any = "## 조사 요약\nINC-001 inference-worker OOM: limit 512Mi 부족",
                  page: int = 0, pages: int = 1) -> list[list[dict[str, Any]]]:
    out: list[list[dict[str, Any]]] = [[{"recordId": f"other-{i}", "recordType": "investigation_summary_md",
                                          "content": "다른 기록"}] for i in range(pages)]
    out[page].append({"recordId": record_id, "recordType": "investigation_summary_md", "content": content})
    return out


class FakeProposer:
    """approver.propose.Proposer 대역. 호출을 기록하고 report 를 한 번만 채운다. 실제 동작은 approval_executor/tests/test_propose.py 가 본다."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self.calls: list[tuple[str, str, str, str]] = []

    def run(self, state_key: str, incident_id: str, request_id: str, summary: str, records: Any = None) -> Any:
        self.calls.append((state_key, incident_id, request_id, summary))
        got = self.store.get(state_key)
        st = json.loads(got[0].decode("utf-8"))
        st["report"] = {"status": "bound", "request_id": request_id, "requested_at": "2026-12-19T03:11:00.000Z",
                        "occurrence": 0, "bound_at": "2026-12-19T03:11:00.000Z"}
        self.store.put(state_key, (json.dumps(st, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), if_match=got[1])
        return SimpleNamespace(outcome="posted", reason="", action_id="", warnings=[])


class FakeSlack:
    def __init__(self, fail: int = 0) -> None:
        self.texts: list[str] = []
        self.fail = fail
        self.lock = threading.Lock()

    def post(self, text: str) -> str:
        with self.lock:
            if self.fail > 0:
                self.fail -= 1
                raise RuntimeError("slack down")
            self.texts.append(text)
            return f"1800000000.{len(self.texts):06d}"


def event(status: str = "COMPLETED", task_id: str = "a1b2c3d4-task", *, detail_type: str | None = None,
          created_at: str = "2026-12-19T03:01:00Z", updated_at: str = "2026-12-19T03:10:00Z",
          execution_id: str | None = "exec-1", summary_record_id: str | None = "rec-1",
          agent_space_id: str = AGENT_SPACE, event_id: str = "evt-1") -> dict[str, Any]:
    names = {"COMPLETED": "Completed", "FAILED": "Failed", "TIMED_OUT": "Timed Out", "CANCELLED": "Cancelled",
             "IN_PROGRESS": "In Progress", "PENDING_START": "Created", "LINKED": "Linked", "SKIPPED": "Skipped"}
    meta = {"agent_space_id": agent_space_id, "task_id": task_id}
    if execution_id:
        meta["execution_id"] = execution_id
    data = {"task_type": "INVESTIGATION", "priority": "CRITICAL", "status": status, "created_at": created_at,
            "updated_at": updated_at}
    if summary_record_id and status == "COMPLETED":
        data["summary_record_id"] = summary_record_id
    return {"version": "0", "id": event_id, "detail-type": detail_type or f"Investigation {names.get(status, status)}",
            "source": "aws.aidevops", "account": "000000000000", "time": updated_at, "region": "ap-northeast-2",
            "resources": [], "detail": {"version": "1.0.0", "metadata": meta, "data": data}}


def incident_state(webhook_response_id: str | None = "a1b2c3d4-task", **over: Any) -> dict[str, Any]:
    """Collector 가 웹훅을 보낸 직후의 상태(golden 기반)."""
    st = golden()
    st["steps"] = {"evidence": "done", "investigation": "done", "summary": "done"}
    st["investigation"] = {"status": "sent", "finished_at": "2026-12-19T03:00:30.000Z", "http_status": 200, "attempts": 1}
    if webhook_response_id:
        st["webhook_response_id"] = webhook_response_id
    st.update(over)
    return st
