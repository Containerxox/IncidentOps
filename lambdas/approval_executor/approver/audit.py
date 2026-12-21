"""감사 기록: 실제로 시도한 변경 요청(api_calls)과 실행하지 않은 요청(actions/attempts/).

원칙
  - planned_calls 는 보내기 전에 적은 계획이고, api_calls 는 실제로 시도한 요청이다. 계획만 보고 실행했다고 읽지 않는다.
  - api_calls 의 outcome: response(응답을 받음) / not_sent(보내지 못함) / unknown(처리 여부를 모름, http_status 없음).
    중단된 실행처럼 요청 여부 자체를 모르면 api_calls 를 추측해 채우지 않고 null 로 둔다.
  - 저장하는 값은 정해진 항목뿐이다. 서버 주소, 쿼리, 헤더 전체, 토큰, 요청·응답 본문은 저장하지 않는다.
  - 이 모듈의 기록 실패는 실행 판단을 바꾸지 않는다(변경 요청을 다시 보내거나, 거부를 실행으로 바꾸지 않는다).
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Mapping

from . import http, mask, timeutil
from .store import Precondition, Store, Unavailable

RECORD_VERSION = 2
ATTEMPT_PREFIX = "actions/attempts/"
ATTEMPT_WRITES = 4  # 반복 횟수 갱신의 조건부 쓰기 시도 한도
_RID = re.compile(r"^[A-Za-z0-9:_-]{1,128}$")
_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_VERSION = re.compile(r"^(?:\$LATEST|[0-9]{1,10})$")
_STREAM = re.compile(r"^[0-9/]{10}/[A-Za-z0-9_$\[\]./-]{1,200}$")
_UID = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
REQUEST_ID_HEADERS = ("audit-id", "x-github-request-id")  # Kubernetes API 서버, GitHub


def _match(pattern: re.Pattern[str], v: Any) -> str:
    return v if isinstance(v, str) and pattern.match(v) else ""


@dataclass(frozen=True)
class Executor:
    """이 요청을 처리하는 Lambda 실행. 함수 ARN 은 계정 ID 가 들어 있어 쓰지 않는다."""

    request_id: str = ""
    function: str = ""
    version: str = ""
    log_stream: str = ""

    @classmethod
    def of(cls, context: Any) -> "Executor":
        return cls(_match(_RID, getattr(context, "aws_request_id", None)), _match(_NAME, getattr(context, "function_name", None)),
                   _match(_VERSION, getattr(context, "function_version", None)),
                   _match(_STREAM, getattr(context, "log_stream_name", None)))

    def record(self) -> dict[str, str]:
        """기록용(값이 없는 항목은 빈 문자열 = 확인 불가)."""
        return {"request_id": self.request_id, "function": self.function, "version": self.version, "log_stream": self.log_stream}


@dataclass
class Trace:
    """변경 요청의 실제 시도 기록. 요청 직전에 unknown 으로 넣고 결과를 안 뒤에 고친다."""

    executor: Executor
    now: Callable[[], datetime]
    calls: list[dict[str, Any]] = field(default_factory=list)

    def send(self, call: Mapping[str, Any], fn: Callable[[], http.Response]) -> http.Response:
        """fn 을 한 번만 부른다(재시도 없음). 예상 못한 오류는 처리 여부를 모르는 것으로 본다."""
        rec: dict[str, Any] = {**call, "attempted_at": timeutil.iso(self.now()), "finished_at": None, "outcome": "unknown", "http_status": None}
        self.calls.append(rec)
        try:
            r = fn()
        except http.NotSent:
            rec["outcome"] = "not_sent"
            raise
        except http.Uncertain:
            raise
        except Exception as e:  # noqa: BLE001 - 요청이 처리됐는지 모른다
            raise http.Uncertain(f"예상 못한 오류({type(e).__name__})") from None
        finally:
            rec["finished_at"] = timeutil.iso(self.now())
        rec["outcome"], rec["http_status"] = "response", r.status
        rec.update(response_ids(r))
        return r


def response_ids(r: http.Response) -> dict[str, str]:
    """응답에서 식별자만 꺼낸다: 서버 요청 ID, 삭제된 Pod 의 UID, merge SHA. 형식이 다르면 넣지 않는다."""
    out: dict[str, str] = {}
    try:
        heads = {str(k).lower(): v for k, v in r.headers.items()}
        rid = next((v for v in (_match(_RID, heads.get(h)) for h in REQUEST_ID_HEADERS) if v), "")
        data = r.json()
        data = data if isinstance(data, dict) else {}
        meta, details = data.get("metadata"), data.get("details")
        uid = _match(_UID, meta.get("uid") if isinstance(meta, dict) else None) or \
            _match(_UID, details.get("uid") if isinstance(details, dict) else None)
        sha = _match(_SHA, data.get("sha")) if data.get("merged") is True else ""
        out = {k: v for k, v in (("server_request_id", rid), ("response_uid", uid), ("response_merge_sha", sha)) if v}
    except Exception:  # noqa: BLE001 - 식별자를 못 읽어도 요청 결과는 그대로다
        pass
    return out


def summary(calls: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """로그용 요약. S3 기록이 실패해도 CloudWatch Logs 로 대조할 수 있게 한다."""
    if calls is None:
        return None
    keys = ("operation", "outcome", "http_status", "server_request_id")
    return [{k: c[k] for k in keys if k in c} for c in calls]


# ---------- 실행하지 않은 요청 ----------

@dataclass
class Attempt:
    """실행 요청 하나의 진행 상황. 실행하지 않고 끝나면 이 내용을 남긴다."""

    stage: str = "lookup"  # lookup | approval | verify | claim | consume | preflight | record
    incident_id: str = ""
    task_id: str = ""
    action_id: str = ""
    plan_id: str = ""
    kind: str = ""
    approval_ts: str = ""
    approval_user: str = ""
    approval_consumed: bool | None = False  # None = 소비 기록이 저장됐는지 모른다
    skip: bool = False  # 이미 실행 기록이 있는 조치다(실행 기록이 결과를 가진다)


def attempt_key(a: Attempt, code: str) -> str:
    """같은 조치안·승인·단계·사유 종류는 같은 객체다(반복 요청으로 객체가 늘지 않는다)."""
    raw = "\n".join((a.action_id, a.plan_id, a.approval_ts, a.stage, code))
    return f"{ATTEMPT_PREFIX}{a.incident_id}/{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}.json"


def save_attempt(store: Store, a: Attempt, code: str, reason: str, ex: Executor, now: datetime,
                 sleep: Callable[[float], None]) -> str:
    """실행하지 않은 요청을 남긴다. 반환: created | repeated | same_request | contention | failed.

    처음이면 If-None-Match 로 만들고, 이미 있으면 If-Match 로 횟수와 마지막 시각만 고친다.
    횟수는 참고값이다: 저장 실패·경합 소진이면 빠지고(로그에만 남는다), 쓰기 응답을 잃은 뒤 다른 요청이 끼어들면 한 번 더 셀 수 있다.
    """
    key, at, text = attempt_key(a, code), timeutil.iso(now), mask.cut(reason, 500)
    body = {"record_version": RECORD_VERSION, "result": "not_executed", "incident_id": a.incident_id, "task_id": a.task_id or None,
            "action_id": a.action_id or None, "plan_id": a.plan_id or None, "kind": a.kind or None, "stage": a.stage, "result_code": code,
            "approval": {"ts": a.approval_ts, "user": a.approval_user, "consumed": a.approval_consumed} if a.approval_ts else None,
            "api_calls": [], "first_reason": text, "last_reason": text, "first_rejected_at": at, "last_rejected_at": at, "count": 1,
            "first_request_id": ex.request_id, "last_request_id": ex.request_id}
    try:
        for i in range(ATTEMPT_WRITES):
            if i:
                sleep(random.uniform(0.02, 0.05 * (2 ** i)))
            try:
                store.put(key, _json(body), if_none_match=True)
                return "created"
            except Precondition:
                pass
            got = store.get(key)
            if got is None:
                continue
            cur = json.loads(got[0].decode("utf-8"))
            if ex.request_id and cur.get("last_request_id") == ex.request_id:
                return "same_request"  # 앞선 쓰기가 저장됐는데 응답만 잃었다: 다시 세지 않는다
            cur.update({"count": int(cur["count"]) + 1, "last_rejected_at": max(at, str(cur["last_rejected_at"])), "last_reason": text,
                        "last_request_id": ex.request_id})
            try:
                store.put(key, _json(cur), if_match=got[1])
                return "repeated"
            except Precondition:
                continue
        return "contention"
    except (Unavailable, ValueError, KeyError, TypeError, AttributeError):
        return "failed"  # 해석할 수 없는 기존 기록은 덮지 않는다


def save_result(store: Store, key: str, rec: dict[str, Any], etag: str, sleep: Callable[[float], None]) -> tuple[bool, str]:
    """실행 결과를 실행 기록에 쓴다. 실패하면 다시 읽어 확인하고 기록만 한 번 더 쓴다(변경 요청은 다시 보내지 않는다)."""
    data, why = _json(rec), ""
    for i in range(2):
        if i:
            sleep(random.uniform(0.05, 0.2))
        try:
            store.put(key, data, if_match=etag)
            return True, ""
        except (Precondition, Unavailable) as e:
            why = mask.err(e)
        try:
            got = store.get(key)
        except Unavailable:
            continue
        if got is None:
            return False, why
        if got[0] == data:
            return True, ""  # 저장됐는데 응답만 잃었다
        if got[1] != etag:
            return False, why + " (다른 실행이 기록을 바꿨다: 덮지 않는다)"
    return False, why


def _json(data: Any) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def approval_status(calls: list[dict[str, Any]]) -> dict[str, str]:
    """GitHub 승인 상태의 기록(success)·회수(failure) 결과. yes | no | unknown | not_requested."""
    def of(op: str) -> str:
        c = next((c for c in reversed(calls) if c.get("operation") == op), None)
        if c is None:
            return "not_requested"
        if c["outcome"] == "not_sent":
            return "no"
        if c["outcome"] != "response" or c["http_status"] >= 500:
            return "unknown"
        return "yes" if c["http_status"] == 201 else "no"
    return {"recorded": of("approval_status"), "revoked": of("approval_revoke")}
