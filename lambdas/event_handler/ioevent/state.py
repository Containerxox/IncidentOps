"""사건 상태 객체(state/open/<key>.json, schema 1) 읽기·조건부 갱신.

형식은 Collector `internal/incident/state.go` 와 golden 파일(testdata/state_v1*.json)이 정한다.
- 상태를 dict 그대로 읽고 L4 가 맡은 필드만 고친다. 그래서 다른 구성 요소가 쓴 필드와 L4 가 모르는 필드가 그대로 남는다.
- Go State 는 최상위의 모르는 필드만 보존한다(중첩 객체 안의 모르는 키는 Collector 가 다시 쓸 때 사라진다).
  그래서 `report` 등 기존 객체에는 Go 구조체에 있는 키만 쓰고, L4 전용 기록은 최상위 `event_handler` 에 둔다.

ioevent 가 쓰는 필드: task_id, match_method(처음 한 번), investigation_event, pending_notices(추가만),
event_handler(L4 전용: 추가한 알림 ID). 승인 요청 관련 필드(report·pending_action·thread)는 approver.propose 가 쓴다.
"""

from __future__ import annotations

import json
import random
import time
from datetime import datetime
from typing import Any, Callable

from . import events, mask, timeutil
from .store import Precondition, Store, Unavailable

STATE_PREFIX = "state/open/"
MAX_ATTEMPTS = 6


class Gone(Exception):
    """상태 객체가 없어졌다(키가 바뀜)."""


class Conflict(Unavailable):
    """조건부 쓰기 경합이 계속돼 갱신하지 못했다."""


class Abort(Exception):
    """갱신 함수가 다시 확인한 결과 진행하면 안 된다고 판단했다(쓰지 않는다)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def decode(data: bytes) -> dict[str, Any]:
    st = json.loads(data.decode("utf-8"))
    if not isinstance(st, dict) or st.get("schema") != 1:
        raise ValueError("schema 1 상태 객체가 아니다")
    return st


def encode(st: dict[str, Any]) -> bytes:
    return (json.dumps(st, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def load_open(store: Store) -> list[tuple[str, dict[str, Any]]]:
    """열린 사건 표지를 모두 읽는다. 읽을 수 없는 객체가 하나라도 있으면 판단을 멈춘다(그 객체가 매칭 대상일 수 있다)."""
    out: list[tuple[str, dict[str, Any]]] = []
    for key in store.list(STATE_PREFIX):
        if not key.endswith(".json"):
            continue
        obj = store.get(key)
        if obj is None:
            continue  # 목록과 읽기 사이에 바뀜(Collector 는 지우지 않지만 대비)
        try:
            out.append((key, decode(obj[0])))
        except ValueError as e:
            raise Unavailable(f"상태 객체 해석 실패: {key}") from e
    return out


def mutate(store: Store, key: str, fn: Callable[[dict[str, Any]], bool],
           sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """조건부 갱신 루프. fn 이 True 를 돌려주면 If-Match 로 쓴다. 412 면 다시 읽고 fn 을 처음부터 다시 적용한다."""
    for attempt in range(MAX_ATTEMPTS):
        if attempt:
            sleep(random.uniform(0.02, 0.05 * (2 ** attempt)))
        obj = store.get(key)
        if obj is None:
            raise Gone(key)
        st = decode(obj[0])
        if not fn(st):
            return st
        try:
            store.put(key, encode(st), if_match=obj[1])
            return st
        except Precondition:
            continue
    raise Conflict(f"조건부 갱신 경합 소진: {key}")


# ---- 필드 조작(순수 함수: 상태 dict 만 바꾼다) ----

def l4(st: dict[str, Any]) -> dict[str, Any]:
    eh = st.get("event_handler")
    if not isinstance(eh, dict):
        eh = {}
        st["event_handler"] = eh
    return eh


def add_notice(st: dict[str, Any], nid: str, kind: str, detail: str) -> bool:
    """예외 알림을 한 번만 추가한다.

    Collector 는 게시한 알림을 pending_notices 에서 지우고 따로 기록하지 않는다. 그래서 pending_notices 만 보면
    같은 이벤트가 게시 뒤에 다시 왔을 때 알림이 두 번 게시된다. L4 가 추가한 ID 를 event_handler.notice_ids 에 남긴다.
    """
    pending = st.get("pending_notices")
    if not isinstance(pending, list):
        pending = []
        st["pending_notices"] = pending
    eh = l4(st)
    added = eh.get("notice_ids")
    if not isinstance(added, list):
        added = []
        eh["notice_ids"] = added
    if nid in added or any(isinstance(n, dict) and n.get("id") == nid for n in pending):
        return False
    pending.append({"id": nid, "kind": kind, "detail": mask.cut(detail, 500)})
    added.append(nid)
    return True


def update_investigation_event(st: dict[str, Any], ev: events.InvestigationEvent) -> bool:
    """마지막 조사 이벤트를 기록한다. 같은 조사에서 더 늦은 이벤트만 반영하고, 끝난 상태를 진행 중으로 되돌리지 않는다."""
    cur = st.get("investigation_event")
    if isinstance(cur, dict) and cur.get("task_id") == ev.task_id:
        cur_final = cur.get("status") in events.FINAL
        if cur_final and not ev.final:
            return False  # 늦게 도착한 진행 중 이벤트
        cur_at = timeutil.parse(cur.get("at"))
        if cur_at is not None and ev.updated_at <= cur_at and not (ev.final and not cur_final):
            return False  # 같은 이벤트 재전송이거나 더 오래된 이벤트
    st["investigation_event"] = {"status": ev.status, "task_id": ev.task_id, "at": timeutil.iso(ev.updated_at)}
    return True


def prefix_of(st: dict[str, Any]) -> str:
    """증거 위치. Collector 가 만든 형식(incidents/YYYY/MM/INC-xxx/)만 받는다."""
    p, inc = st.get("prefix"), st.get("incident_id")
    if not isinstance(p, str) or not isinstance(inc, str) or not p.startswith("incidents/") or \
            not p.endswith(f"/{inc}/") or ".." in p:
        raise ValueError("상태의 prefix 형식이 올바르지 않다")
    return p


def opened_at(st: dict[str, Any]) -> datetime | None:
    return timeutil.parse(st.get("opened_at"))
