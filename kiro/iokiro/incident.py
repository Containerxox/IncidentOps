"""사건 상태(S3) 확인. 이번 요청의 사건이 맞는지와 지금도 조치 대상인지를 상태 원본으로 판단한다."""

from __future__ import annotations

from typing import Any

from approver import rules
from approver.state import decode, obj

KEYS = ("environment", "cluster", "namespace", "workload", "fault_class")


class Stop(Exception):
    """이 요청을 더 진행하지 않는다(이유는 운영자에게 보여도 되는 문장)."""


def parse(got: tuple[bytes, str] | None) -> dict[str, Any]:
    if got is None:
        raise Stop("사건 상태가 없다")
    try:
        return decode(got[0])
    except ValueError:
        raise Stop("사건 상태를 해석할 수 없다") from None


def read(trail: Any, store: Any, key: str, purpose: str) -> dict[str, Any]:
    return parse(trail.call("s3", "get_object", key, purpose, lambda: store.get(key), note=lambda r: {"found": r is not None}))


def key_path(st: dict[str, Any]) -> str:
    return "/".join(str(obj(st, "key").get(k)) for k in KEYS)


def same_request(st: dict[str, Any], run: dict[str, Any]) -> list[str]:
    """요청이 이 사건의 현재 요청인가. 아니면 아무것도 게시하지 않는다."""
    out = []
    if st.get("incident_id") != run["incident_id"]:
        out.append("상태의 사건 번호가 요청과 다르다")
    if obj(st, "report").get("request_id") != run["request_id"]:
        out.append("이 사건의 현재 보고 요청이 아니다")
    if st.get("task_id") != run["task_id"]:
        out.append("이 사건의 조사 ID 와 다르다")
    if key_path(st) != run["key"]:
        out.append("상태의 사건 키가 요청과 다르다")
    return out


def firing(st: dict[str, Any]) -> bool:
    return any(isinstance(f, dict) and f.get("status") == "firing" for f in obj(st, "fingerprints").values())


def not_actionable(st: dict[str, Any], occurrence: Any) -> list[str]:
    """지금 조치안을 만들 수 없는 이유. 알림의 실시간 상태는 L5 가 Alertmanager 에서 다시 확인한다(Kiro 에는 그 권한이 없다)."""
    out = [] if st.get("status") == "open" else ["사건이 이미 해소됐다"]
    if not firing(st):
        out.append("사건 상태에 발생 중인 알림이 없다")
    if st.get("reopen_count") != occurrence:
        out.append("준비한 뒤 사건이 재발했다")
    return out + rules.r1(st)
