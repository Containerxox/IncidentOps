"""Ops Agent 백로그 작업 조회(GetBacklogTask). reference 기반 매칭(docs/L4_REFERENCE_MATCHING_PLAN.md)에서만 쓴다.

[확인: 2026-12-23 실측] Collector Webhook 의 incidentId·title·description 이 작업의 reference.referenceId·title·description
으로 그대로 남는다. [확인: Service Authorization Reference] aidevops:GetBacklogTask 는 Read, 리소스 agentspace(필수).
읽기 전용이라 다시 불러도 부작용이 없다. 실패는 모두 BacklogUnavailable 로 바꿔 호출한 쪽이 "연결하지 않음"으로 처리한다.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from . import timeutil


class BacklogUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def client_config() -> Any:
    """짧은 시간 제한과 재시도 1회(Lambda 제한 시간 보호). 조회 실패는 연결하지 않는 쪽으로 처리한다."""
    from botocore.config import Config as BotoConfig

    return BotoConfig(connect_timeout=3, read_timeout=5, retries={"max_attempts": 2, "mode": "standard"})


def _time(v: Any) -> datetime | None:
    if isinstance(v, datetime):
        return timeutil.parse(v.isoformat())
    return timeutil.parse(v if isinstance(v, str) else None)


def fetch_task(client: Any, agent_space_id: str, task_id: str) -> dict[str, Any]:
    """작업 하나를 읽어 매칭에 필요한 필드만 돌려준다(시각은 datetime 으로)."""
    if client is None:
        raise BacklogUnavailable("백로그 조회 클라이언트가 없다")
    try:
        resp = client.get_backlog_task(agentSpaceId=agent_space_id, taskId=task_id)
    except ClientError as e:
        code = (e.response.get("Error", {}) or {}).get("Code", "ClientError")
        raise BacklogUnavailable(f"GetBacklogTask 실패({code})") from e
    except BotoCoreError as e:
        raise BacklogUnavailable(f"GetBacklogTask 실패({type(e).__name__})") from e
    task = resp.get("task") if isinstance(resp, dict) else None
    if not isinstance(task, dict):
        raise BacklogUnavailable("GetBacklogTask 응답에 task 가 없다")
    ref = task.get("reference") if isinstance(task.get("reference"), dict) else {}
    return {
        "agent_space_id": task.get("agentSpaceId"),
        "task_id": task.get("taskId"),
        "task_type": task.get("taskType"),
        "title": task.get("title") if isinstance(task.get("title"), str) else "",
        "description": task.get("description") if isinstance(task.get("description"), str) else "",
        "reference_system": ref.get("system"),
        "reference_id": ref.get("referenceId"),
        "primary_task_id": task.get("primaryTaskId"),
        "has_linked_tasks": task.get("hasLinkedTasks"),
        "created_at": _time(task.get("createdAt")),
    }
