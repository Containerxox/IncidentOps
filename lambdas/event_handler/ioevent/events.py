"""EventBridge `aws.aidevops` 조사 이벤트 해석.

형식 [확인: AWS DevOps Agent events detail reference]:
  detail.version "1.0.0"
  detail.metadata {agent_space_id, task_id, execution_id(선택)}
  detail.data {task_type, priority, status, created_at, updated_at, summary_record_id(선택)}
값이 없는 필드는 null 이 아니라 아예 빠진다. 이벤트에는 INC 번호도 요약 본문도 없다.
실제 이벤트와 같은지는 단계 4(V5)에서 확인한다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import timeutil

SOURCE = "aws.aidevops"
INVESTIGATION_PREFIX = "Investigation "

# EventBridge data.status -> 상태 JSON investigation_event.status(Collector 와 같은 소문자 이름)
_STATUS = {
    "PENDING_START": "pending_start",
    "IN_PROGRESS": "in_progress",
    "COMPLETED": "completed",
    "FAILED": "failed",
    "TIMED_OUT": "timed_out",
    "CANCELLED": "cancelled",
    "CANCELED": "cancelled",  # 백로그 API 는 CANCELED 로 쓴다
    "PENDING_TRIAGE": "pending_triage",
    "LINKED": "linked",
    "SKIPPED": "skipped",
}

# 더 기다릴 필요가 없는 조사 상태. Collector incident.IsInvestigationFinal 과 같다.
FINAL = frozenset({"completed", "failed", "timed_out", "cancelled", "linked", "skipped"})

# S3 키에 들어가므로 문자 집합을 제한한다(경로 조작 방지).
_TASK_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_EXEC_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")  # ListJournalRecords executionId 패턴 [확인]


class InvalidEvent(ValueError):
    pass


@dataclass(frozen=True)
class InvestigationEvent:
    event_id: str
    detail_type: str
    agent_space_id: str
    task_id: str
    execution_id: str | None
    status: str  # 소문자(_STATUS 값)
    created_at: datetime | None  # 조사 생성 시각
    updated_at: datetime  # 이 이벤트가 나타내는 마지막 갱신 시각(순서 비교 기준)
    summary_record_id: str | None

    @property
    def final(self) -> bool:
        return self.status in FINAL


def _s(d: Any, key: str) -> str | None:
    if not isinstance(d, dict):
        return None
    v = d.get(key)
    return v.strip() if isinstance(v, str) and v.strip() else None


def parse(event: Any) -> InvestigationEvent | None:
    """조사 이벤트면 해석하고, 처리 대상이 아닌 이벤트(완화 단계 등)는 None. 형식 오류는 InvalidEvent."""
    if not isinstance(event, dict):
        raise InvalidEvent("이벤트가 객체가 아니다")
    if event.get("source") != SOURCE:
        raise InvalidEvent("source 가 aws.aidevops 가 아니다")
    detail_type = _s(event, "detail-type") or ""
    if not detail_type.startswith(INVESTIGATION_PREFIX):
        return None  # Mitigation 이벤트는 처리하지 않는다(설계 범위 밖, V40)
    detail = event.get("detail")
    if not isinstance(detail, dict):
        raise InvalidEvent("detail 이 없다")
    version = _s(detail, "version") or ""
    if not version.startswith("1."):
        raise InvalidEvent("지원하지 않는 detail.version")
    meta, data = detail.get("metadata"), detail.get("data")
    agent_space_id, task_id = _s(meta, "agent_space_id"), _s(meta, "task_id")
    if not agent_space_id or not task_id:
        raise InvalidEvent("agent_space_id·task_id 가 없다")
    if not _TASK_ID.match(task_id):
        raise InvalidEvent("task_id 형식이 올바르지 않다")
    execution_id = _s(meta, "execution_id")
    if execution_id and not _EXEC_ID.match(execution_id):
        raise InvalidEvent("execution_id 형식이 올바르지 않다")
    raw_status = _s(data, "status") or ""
    status = _STATUS.get(raw_status.upper())
    if status is None:
        raise InvalidEvent("알 수 없는 조사 상태")
    updated = timeutil.parse(_s(data, "updated_at") or _s(event, "time") or "")
    if updated is None:
        raise InvalidEvent("updated_at 이 없다")
    summary = _s(data, "summary_record_id")
    return InvestigationEvent(
        event_id=_s(event, "id") or "",
        detail_type=detail_type,
        agent_space_id=agent_space_id,
        task_id=task_id,
        execution_id=execution_id,
        status=status,
        created_at=timeutil.parse(_s(data, "created_at") or ""),
        updated_at=updated,
        summary_record_id=summary,
    )
